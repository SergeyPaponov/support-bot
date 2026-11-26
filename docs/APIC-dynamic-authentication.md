# APIC dynamic authentication and token management

Implemented in `feature/transaction-only-fixed-window` from `537b2ae`.
The production application now obtains APIC tokens dynamically. There is no static
access-token fallback, persistence, background refresh, refresh-token grant or new
dependency. Public Support Bot authentication remains `SERVER_API_KEY`; clients
still submit only `{"transaction_id":"..."}` to `POST /api/analyze`.

## Ownership and integration

`src/apic-auth.ts` contains `ApicTokenManager`, the injectable `ApicTokenProvider`
interface and the shared `requestApicText` resource-request helper. The existing
production application creates one Analyzer/Providers graph for the process;
its single Token Manager is reused by Analytics pagination, Management name-list
pagination and specification retrieval across all incoming analyses. It is not
created per request or per page. Tests can inject a token provider into Providers
without a process-wide singleton leaking state across tests. Embeddings creating
additional Providers instances should inject the same provider when they represent
one application instance.

`src/http.ts` remains the network boundary, including its timeout, proxy-aware
fetch, TLS validation, redirect prohibition, response cap and structured logging.
`UpstreamHttpError` adds a numeric `upstreamStatus` for internal 401 detection;
the existing public `UPSTREAM_HTTP_ERROR` code, message and 502 status are unchanged
for non-authentication resource failures. No raw error-text parsing is used.

The Analyzer's fixed 14-day UTC window, configured transaction field, pagination,
transaction aggregation, versioned `api_ref`, safe `api_name` fallback, scope/spec
checks, successful response schema and genuine empty-search HTTP 404 are preserved.
Pattern-Aware Sanitization source/policy and the LLM prompt/size checks are unchanged.
No MCP transport or route is introduced.

## Configuration and migration

| Variable | Required/default | Placement |
| --- | --- | --- |
| `APIC_TOKEN_URL` | Required full HTTPS endpoint, normally `https://<apic-host>/api/token` | ConfigMap / private local `.env` |
| `APIC_TOKEN_USERNAME` | Required, nonblank | Secret |
| `APIC_TOKEN_PASSWORD` | Required, nonblank | Secret |
| `APIC_TOKEN_REALM` | Required, nonblank, deployment's actual APIC realm | Secret |
| `APIC_TOKEN_CLIENT_ID` | Required, nonblank | Secret |
| `APIC_TOKEN_CLIENT_SECRET` | Required, nonblank | Secret |
| `APIC_TOKEN_TTL_SECONDS` | 28800; positive integer, at most 2147483647 | ConfigMap |
| `APIC_TOKEN_EXPIRY_BUFFER_SECONDS` | 300; integer 0–2147483647 | ConfigMap |

Blank/malformed numeric settings fail startup; defaults apply only when absent.
Credential strings are validated without trimming their actual supplied values.
The token URL must use HTTPS even on loopback, with no userinfo, query, fragment
or template placeholders. Local tests intercept HTTPS URLs or trust an ephemeral
mock CA; production TLS validation is never disabled.

Migration:

1. Replace `APIC_TOKEN` in private local environment and OpenShift Secret/overlays
   with the five required auth fields above. Keep `SERVER_API_KEY` and `LLM_API_KEY`.
2. Set the actual token URL, realm and client credentials for the APIC deployment;
   `.env.example` and `secret.example.yaml` intentionally contain empty credentials.
3. Ensure the APIC user/client supports the password grant and has the existing
   `api-analytics:view` / `product:view` privileges in the configured scope.
4. Allow token-endpoint DNS/egress in addition to Analytics/Management/LLM. Use the
   existing CA mount and `NODE_EXTRA_CA_CERTS` for private trust, retaining proxy
   settings and certificate validation.
5. Roll out/restart through the approved deployment process after updating config.
   `envFrom.secretRef` already references `support-bot-secrets`; the Secret template
   now has seven empty keys. Remove the obsolete static field from that Secret.

No new credentials are accepted in the public HTTP request. Supplying only the
old `APIC_TOKEN` fails required configuration validation. If it remains alongside
valid new fields, it is stripped as an unknown field and never used as fallback.
Do not commit real `.env`, credential files or populated Secret manifests.

## Authentication protocol and response validation

The first APIC operation performs the configured HTTPS POST:

```http
POST /api/token
Content-Type: application/json
Accept-Encoding: *
```

The JSON body has exactly `username`, `password`, `realm`, `client_id`,
`client_secret`, `grant_type: "password"`. Credentials are not sent in URL query
parameters. Authentication does not use `requestApicText` and cannot recursively
trigger 401 recovery. Redirects remain prohibited.

The JSON response must have a nonempty RFC 6750 Bearer-compatible `access_token`
(up to 16384 characters, no whitespace/header injection) and `token_type: "Bearer"`
(case-insensitive). `expires_in`, if present, must be a positive integer number
≤2147483647; strings, null, fractions and nonpositive values are invalid. Only
absence enables the configured TTL fallback. Extra fields, including `refresh_token`,
are not used or retained by the cache. Malformed JSON, oversized bodies, invalid
tokens/type/TTL, auth HTTP errors, transport/timeout/TLS errors and a token expired
on receipt produce controlled `APIC_AUTHENTICATION_FAILED` with HTTP 502.

## Cache, expiration and single-flight

The manager retains one cached access token, expiration/refresh thresholds and one
in-flight authentication Promise. Only memory is used; no Redis/database, file
cache, Secret update or external store is written. Process restart loses the token.

Expiry uses a monotonic clock (`performance.now`) captured **before** auth I/O:

```text
ttlMs = (expires_in, or configured fallback when absent) × 1000
expiresAt = requestStart + ttlMs
effectiveBuffer = min(configuredBufferSeconds × 1000, ttlMs / 2)
refreshAt = expiresAt - effectiveBuffer
cache reusable iff now < refreshAt
```

Wall-clock UTC expiration/refresh timestamps in logs are informational; changes to
the wall clock cannot extend cache lifetime. The buffer clamp gives short-lived
tokens half their lifetime instead of immediately refreshing forever. A newly
received, still-unexpired token can satisfy the current authentication even if I/O
already consumed its refresh buffer; the next independent lookup then refreshes.
An already-expired-on-arrival token is rejected without looping internally.

No auth request happens at startup, probes or while the process is idle. Once a
token reaches its threshold, the next APIC operation refreshes it. Simultaneous
cache misses/refreshes await one shared Promise and receive the same result/error.
The Promise is cleared after success or failure. Failed refresh never falls back
to the old token, and later operations can try again. Tokens are opaque; no JWT
claims are trusted to override the server's `expires_in`.

Every OpenShift replica/process has its own cache and single-flight state. They do
not coordinate refreshes; first traffic after rollout can cause one auth request
per replica. Credential rotation requires restart because config is read at startup.

## 401 recovery and error boundaries

Each resource request obtains a token and sends `Authorization: Bearer <token>`.
Only a **resource** HTTP 401 triggers recovery:

1. Invalidate the cache only if its value still matches the token used by that
   failed request. A delayed old-token 401 leaves a newer cached token intact.
2. Obtain a valid token through the same manager/single-flight mechanism.
3. Retry the original resource request once with identical URL/query/method/body
   and non-auth headers, replacing only Authorization and the per-attempt timeout.
4. A second 401 conditionally invalidates the rejected retry token and returns
   HTTP 502 `APIC_AUTHENTICATION_FAILED`; there is no third resource attempt.

403/404/5xx and transport errors do not themselves invalidate/refresh/retry.
Non-401 failures on an allowed retry retain their original upstream errors.
An authentication endpoint 401 is never retried automatically. An APIC failure is
not a failure of the incoming Support Bot consumer's Bearer key, so it never
becomes consumer HTTP 401. Successful empty Analytics search remains the existing
`404 TRANSACTION_NOT_FOUND` with its specified English message.

`UPSTREAM_TIMEOUT_MS` remains the timeout **per network attempt** (20000 default).
Authentication and one retry add latency: an initial miss followed by a resource
401 can involve auth → resource → auth → resource, up to four attempt budgets.
Pagination, spec retrieval and LLM are additional stages. Existing 90000 ms
shutdown budget / 105-second pod grace remain best effort; no global analysis
deadline, background refresh or upstream retry policy is introduced.

## Logging and secret protection

The existing Pino/AsyncLocalStorage correlation, levels, masking, destinations,
rotation and bounded shutdown flush remain in use. Auth bodies are an explicit
exception to general response-body logging: **neither raw nor masked auth request
or response bodies are emitted at any level**, including TRACE/`LOG_HTTP_BODY=all`.
Auth metadata and controlled errors are still logged. Other HTTP integrations
retain their existing body logging policy and limits.

| Event | Level |
| --- | --- |
| `APIC_TOKEN_CACHE_HIT`, `APIC_TOKEN_CACHE_MISS`, `APIC_TOKEN_REFRESH_WAIT` | DEBUG |
| `APIC_TOKEN_REFRESH_REQUIRED`, `APIC_TOKEN_REQUEST_STARTED`, `APIC_TOKEN_REQUEST_SUCCEEDED` | INFO |
| `APIC_TOKEN_INVALIDATED`, `APIC_AUTH_RETRY_STARTED` | WARN |
| `APIC_TOKEN_REQUEST_FAILED`, `APIC_AUTH_RETRY_FAILED` | ERROR |

Events contain operation, generated requestId/spans, actual HTTP status or null
where available, duration, expiry/refresh timestamps, safe reason/error codes and
retry metadata. Resource HTTP metadata uses `retryAttempt: 0` for the original
attempt, `1` for its only auth-related retry. The subsequent
[targeted logging revision](targeted-logging-masking.md) preserves original exception
messages, codes, causes, stack frames and transport metadata, masking sensitive
fields/credential fragments instead of substituting generic diagnostics. Grant
bodies, auth response bodies and error-carried copies remain excluded at all levels.
When the original exception code differs from an operation marker, both are kept
as `errorCode` and `operationErrorCode`; the public APIC error contract is unchanged.

Configured credentials are included in the existing logger/sanitizer known-secret
inputs. Each token returned from the manager is registered in **that caller's**
logging context, including cache hits and single-flight waiters. A separate
request-local AsyncLocalStorage set tracks tokens used during each analysis,
independently of logging settings. The existing sanitizer receives these tokens
through its existing `secrets` argument so old/new tokens cannot be echoed in a
diagnosis even when body logging is disabled. Its policy/algorithm is unchanged;
request-local token tracking does not become a second cross-request token cache.
It is bounded by the existing analysis request/pagination budgets and not persisted.

General masking is still not a guarantee for arbitrary confidential free text.
Recommended production settings remain `LOG_LEVEL=info`, `LOG_HTTP_BODY=none`;
auth body exclusion cannot be overridden by these settings.

## Validation and limits

- `npm run typecheck`: passed.
- `npm run build`: passed.
- `npm test`: **232 passed, 0 failed** (170 existing cases + 62 auth cases).
- `node --check scripts/container-smoke.mjs` and `git diff --check`: passed.
- The auth suite uses mocked HTTPS fetchers, synthetic credentials and injected
  clocks for expiry. It covers cache/TTL/buffer, short/expired arrivals, single-flight
  success/failure, recovery, invalid responses, timeout/TLS/transport failures,
  exact 401 replay, retry bounds, concurrent/delayed 401, shared clients, lazy
  startup, safe upstream status, secret masking and request context isolation.
- Existing transaction-only, API identity/version/scope, pagination, 404, analysis,
  sanitization, LLM-size, observability and graceful shutdown regressions pass.
- All seven OpenShift YAML files parse with unique-key validation. Secret template
  keys are empty and its existing Deployment `envFrom` reference is verified.
- `docker build -f Containerfile -t support-bot:apic-auth-review .` (with the
  existing corporate CA passed as a BuildKit secret): passed.
- `node scripts/container-smoke.mjs support-bot:apic-auth-review 10000`: passed.
  The production review image and container smoke test use only loopback mock
  systems. The auth mock uses HTTPS with an ephemeral CA explicitly trusted via
  `NODE_EXTRA_CA_CERTS`; no TLS bypass or real APIC credentials are used. UID 10000
  differs from image USER 1001; read-only rootfs, dropped capabilities, writable
  logs, both policies, one shared lazy auth call, body-canary exclusion, startup
  failure and clean SIGTERM are checked. Temporary certificates/containers are
  cleaned up and not baked into the image.

No live APIC integration, real grant/client entitlement, cluster admission/egress,
OpenShift SCC or Windows runtime has been validated. These require the target
deployment and approved credentials. The implementation follows the supplied
password-grant/response contract; actual realm/client values must come from APIC
administration. New endpoints need the existing trust/proxy/egress configuration.
No unnecessary dependency or architectural service was added.

## Files

Created:

- `src/apic-auth.ts`: manager, resource 401 helper and analysis-local token tracking.
- `test/apic-auth.test.ts`: authentication/concurrency/security integration tests.
- `test/apic-fixtures.ts`: synthetic auth configuration and HTTP mock adapter.
- `docs/APIC-dynamic-authentication.md`: implementation report and migration guide.

Modified:

- `src/config.ts`, `src/analyzer.ts`, `src/apic-analytics.ts`, `src/providers.ts`,
  `src/http.ts`, `src/app.ts`, `src/runtime.ts`, `src/logger.ts`: dynamic auth,
  status-aware resource retries, secret registration and event integration.
- `.env.example`, `deploy/openshift/configmap.yaml`,
  `deploy/openshift/secret.example.yaml`: new auth fields; no static token.
- `README.md`, `deploy/openshift/README.md`, `docs/WP3.1-observability.md`: current
  auth/migration reference and explicit historical WP3.1 logging exception.
- `scripts/container-smoke.mjs`: HTTPS auth mock, ephemeral test CA and non-root
  certificate permissions, shared-cache/lazy/body exclusion assertions.
- `test/apic-analytics.test.ts`, `test/http-observability.test.ts`,
  `test/llm-observability.test.ts`, `test/operational-fixtures.ts`,
  `test/runtime-child.ts`, `test/sanitization.test.ts`, `test/shutdown.test.ts`,
  `test/support.test.ts`, `test/transaction-analysis.test.ts`: dynamic auth fixtures
  and requested 401 behavior while retaining all previous regression assertions.

Implementation choices: HTTPS is mandatory even for token-loopback URLs; token
body logging is disabled at the shared HTTP boundary; short-token buffer is capped
at half TTL; TTL values/token size have conservative validation bounds. These
make the specification concrete without changing the analysis contract. No static
fallback, refresh-token grant, background job or live deployment was introduced.
