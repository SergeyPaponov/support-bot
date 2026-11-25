# WP3.1 — Structured logging and application observability

This report records WP3.1 at commit `537b2ae`. Subsequent
[APIC dynamic authentication](APIC-dynamic-authentication.md) adds token lifecycle
events and one resource-401 recovery retry. Authentication request/response bodies
are always excluded, independently of the general DEBUG body logging settings.

Implemented on `feature/transaction-only-fixed-window`, based on `504aa53`.
The HTTP contract remains `POST /api/analyze` with only `transaction_id`.
The exact 14 × 24 hour UTC Analytics window, configured `APIC_TRANSACTION_FIELD`,
aggregation, versioned `api_ref` preference, unambiguous `api_name` fallback,
organization/catalog checks, response schema and `404 TRANSACTION_NOT_FOUND` remain intact.
MCP is not reintroduced. No merge or deployment is part of this change.

## Architecture and coverage

`src/logger.ts` is the central Pino facade. It validates configuration, applies the
logging-only masker, enriches records from AsyncLocalStorage, serializes errors and
sends the **same serialized JSONL record** to the selected destinations. Pino
`10.4.0` is the only added direct dependency; its transitive dependencies are locked.
Existing dependency versions/integrities are unchanged. No external collector,
OpenTelemetry, tracing backend or new OAuth/provider integration is introduced.

| Boundary | Coverage |
| --- | --- |
| Initialization | Configuration, app/policy initialization, startup, successful readiness, safe startup failure |
| Incoming HTTP | First middleware before probes/auth/JSON parsing; all methods/routes, 4xx/5xx, invalid JSON, Origin/auth failures, client aborts |
| Native HTTP parser | Metadata-only 400/431 before Express; no raw packet, headers or socket addresses |
| Functions | Auth, HTTP analysis handler, analyzer orchestration, Analytics/Management providers, API identity, spec retrieval/validation, LLM, sanitization entry points, shutdown initiation |
| Outgoing HTTP | Shared `requestText` instruments every existing Analytics, Management and LLM request, including each pagination request |
| Shutdown | Existing signal controller, completion/deadline, final handler traces, bounded logger flush |
| Fatal failures | Controlled FATAL for uncaught exceptions/unhandled rejections, bounded flush, exit 1 |

`traceFunction(module, name, fn)` explicitly wraps significant project boundaries.
It preserves synchronous results, asynchronous values, `this` and the original
thrown/rejected error. It records no arguments or return values. It does not
instrument dependencies, native functions, logging internals or every helper.
Entry/exit uses DEBUG; errors use ERROR and monotonic `performance.now()` durations.
Each nested/parallel operation has its own span linked to its parent.

The existing sanitization implementation and policy files are unchanged. Wrappers
around `loadPolicy` and `buildDiagnosticContext` observe their boundaries only.
No logging payload passes through Pattern-Aware Sanitization.

## Configuration

Values are validated at startup using the existing Zod configuration conventions.
Environment booleans accept `true`/`false`; levels and modes use lowercase.
The requested verbose defaults are kept in `.env.example` and the OpenShift ConfigMap.

| Variable | Default | Accepted values / bounds |
| --- | --- | --- |
| `LOG_LEVEL` | `debug` | `trace`, `debug`, `info`, `warn`, `error`, `fatal` |
| `LOG_DESTINATION` | `both` | `stdout`, `file`, `both` |
| `LOG_DIR` | `./logs` | Nonempty operator-controlled directory |
| `LOG_FILE_NAME` | `support-bot.log` | Safe alphanumeric/underscore/hyphen basename, optional `.log`, up to 100 characters; no paths, traversal or Windows device names |
| `LOG_MAX_FILE_SIZE_BYTES` | `5242880` | Integer 512–5242880, includes newline and JSON overhead |
| `LOG_MAX_FILES` | `5` | Integer 1–5, including active |
| `LOG_FUNCTION_TRACE` | `true` | Boolean |
| `LOG_HTTP_BODY` | `all` | `all`, `errors` (HTTP status ≥400), `none` |
| `LOG_HTTP_BODY_MAX_BYTES` | `65536` | Integer 0–1048576, masked serialized body UTF-8 bytes |
| `LOG_INCLUDE_STACK` | `true` | Boolean; source locations only |
| `LOG_ADDITIONAL_SENSITIVE_FIELDS` | Empty | Comma-separated extra field names, up to 4096 characters |
| `LLM_MAX_RESPONSE_BYTES` | `2097152` | Integer 1–2097152 generated UTF-8 bytes |

File/retention/LLM hard caps can be lowered, not raised past the required maxima.
Additional sensitive fields extend mandatory rules; no setting disables them.

TRACE is available for future explicit diagnostics. DEBUG carries function traces
and bodies, INFO carries lifecycle/request/response metadata, WARN carries
recoverable conditions/omissions/truncations, ERROR failed operations, FATAL
unrecoverable application failures. All levels go to the selected destinations;
stderr is reserved for minimal, nonrecursive logger initialization/transport diagnostics.
This replaces WP2.2's synchronous normal/error stdout/stderr split.

## Events, fields and correlation

Every application record includes UTC `timestamp`, string `level`, `event` and
server-generated UUID `requestId`. Request operations also have `spanId` and
`parentSpanId` (null at the root). Function events add `module`, `functionName`,
and exit/error `durationMs`. Error codes come from a fixed safe allowlist; unknown
errors become `INTERNAL_ERROR`. Original exception messages are not serialized.
Pass exceptions through the logger's `error` field; direct top-level `errorMessage`
and `stack` metadata is ignored in favor of the controlled serializer. Accessor-
bearing metadata fails closed without invoking its getters.
Optional stacks contain up to 12 local `src/*.ts`/`dist/src/*.js` frame locations,
without exception text, arbitrary getters, eval content, remote URLs or query strings.
Repeated propagation of the same error object emits its message/stack only once
per request; outer boundaries keep the safe code.

Event families:

- `startup`, `ready`, `startup_failed`, `shutdown_started`, `shutdown_completed`,
  `shutdown_timeout`, `analysis_completed`, `analysis_failed`: existing operational
  envelope (`interface`, `durationMs`, `outcome`, `errorCode`).
- `FUNCTION_ENTER`, `FUNCTION_EXIT`, `FUNCTION_ERROR`.
- `HTTP_REQUEST_IN`, `HTTP_RESPONSE_OUT`, `HTTP_REQUEST_ERROR`, `HTTP_REQUEST_ABORTED`.
- `HTTP_REQUEST_OUT`, `HTTP_RESPONSE_IN`, `HTTP_UPSTREAM_ERROR`.
- `HTTP_RESPONSE_BODY_IN` (upstream), `HTTP_RESPONSE_BODY_OUT` (client),
  `HTTP_BODY_TRUNCATED`, `HTTP_BODY_OMITTED`.
- `LLM_RESPONSE_LIMIT`, `APPLICATION_FATAL`, and controlled `DIAGNOSTIC` events.
- Transport fallback: `LOGGER_TRANSPORT_FAILURE` with a fixed diagnostic code;
  record replacement: `LOG_RECORD_TRUNCATED`.

HTTP records include method, sanitized URL/path, direction, upstream service where
applicable, response status and duration. `HTTP_RESPONSE_IN.durationMs` measures
time to response headers; later function/error durations include body processing.
A transport failure before headers uses `status: null`. HTTP 4xx/5xx retain their
actual status, even if inspecting their error body fails. TLS, timeout, DNS,
connection reset/refusal and cancellation receive safe codes. There is no retry
mechanism added; existing client pagination/timeout/redirect/TLS behavior is retained.

Each HTTP request gets a fresh internal UUID and `X-Request-Id` response header.
External `X-Request-Id` is ignored. Probes are correlated but do not produce analysis
events. Parser failures before a Request exists receive a generated ID in logs;
their minimal native error response does not include this header.

After successful input validation, `transactionId` is logged as `***MASKED***`.
`transactionRef` is a 128-bit prefix of HMAC-SHA256 with a random process-local key.
It links repeated requests for the same transaction **within that process**, without
persisting its raw ID. It changes across restarts/replicas. The key is not exported.
Use the client-visible request ID first, then its transactionRef to find related
requests. A raw transaction ID cannot be searched directly in logs or mapped to a
reference offline. Do not put raw IDs or credentials into ad-hoc diagnostic logs.

Synthetic examples below show selected records from a successful transaction:

```jsonl
{"level":"info","timestamp":"2026-11-24T10:00:00.000Z","event":"HTTP_REQUEST_IN","requestId":"00000000-0000-4000-8000-000000000001","method":"POST","path":"/api/analyze","url":"/api/analyze","direction":"incoming"}
{"level":"debug","timestamp":"2026-11-24T10:00:00.001Z","event":"FUNCTION_ENTER","requestId":"00000000-0000-4000-8000-000000000001","spanId":"00000000-0000-4000-8000-000000000003","parentSpanId":"00000000-0000-4000-8000-000000000002","module":"providers","functionName":"resolveTransactionApi","transactionId":"***MASKED***","transactionRef":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
{"level":"info","timestamp":"2026-11-24T10:00:00.100Z","event":"analysis_completed","requestId":"00000000-0000-4000-8000-000000000001","interface":"REST","durationMs":100,"outcome":"success","errorCode":null,"transactionId":"***MASKED***","transactionRef":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
```

Synthetic upstream failure before any HTTP response:

```jsonl
{"level":"error","timestamp":"2026-11-24T10:00:00.100Z","event":"HTTP_UPSTREAM_ERROR","requestId":"00000000-0000-4000-8000-000000000001","method":"GET","url":"https://analytics.example/api/events?access_token=***MASKED***","upstreamService":"API Connect Analytics","status":null,"durationMs":100,"errorCode":"ETIMEDOUT","errorMessage":"Upstream operation timed out"}
```

Encoded mask markers in actual URL query serialization are also expected. An
upstream HTTP 503 instead produces `HTTP_RESPONSE_IN` and `HTTP_UPSTREAM_ERROR`
with `status: 503`, plus a masked DEBUG body if enabled and safely inspectable.

## Masking and body limits

The separate two-pass, descriptor-based masker inspects plain objects and arrays
without invoking getters or `toJSON`, and never mutates application data. Key
matching is case-insensitive after removing separators, supporting camel/snake/kebab
forms. Mandatory families include authorization/proxy authorization, cookies,
tokens (access/refresh/ID), passwords, client secrets, API/private keys, sessions,
credentials, customer/personal identifiers, names, email/phone/address, account/IBAN,
card/PAN/CVV/CVC/PIN, routing/sort/SWIFT/BIC and transaction/API identifiers.
Additional configured names use the same normalization.

It also handles embedded JSON strings, known configured secrets, previously
discovered sensitive values within a request, common Bearer/Basic/JWT/PEM formats,
email/IBAN/card patterns and sensitive key=value text. URLs lose userinfo/fragments;
known native Management identity path segments and unknown incoming paths are
masked, along with sensitive query values (including JSON-valued queries).
API IDs resolved by the provider are remembered even with body logging disabled.
Header dumps are not collected; if supplied as structured fields to the logger,
they still pass through mandatory masking.

Very short known values (under four characters) are matched as whole tokens in
text to avoid corrupting function names and other unrelated words; recognized
sensitive fields are always masked in full. Controlled error codes remain fixed
allowlisted tokens even if an identifier coincides with part of their spelling.
Text matchers use bounded credential/name lengths to avoid quadratic scans.

Unsafe/cyclic/accessor-bearing/nonplain payloads, binary data and excessive
depth/node/string inspection budgets are omitted with a safe reason. There is
no raw fallback. Request secret tracking is capped; exceeding it suppresses body
logging. Entire incoming request bodies and upstream request bodies (including
LLM prompts) are never logged. Successful and unsuccessful response bodies are
DEBUG only, gated by mode **and** log level. Only complete, safely inspectable
JSON is logged; YAML/HTML/NDJSON/SSE or raw binary is omitted with metadata.
Raw body inspection is capped at 1 MiB independently of the output limit.

Masking precedes serialization and truncation. The limit counts the masked body's
serialized UTF-8 bytes, not character count or raw body size. Larger bodies get
a bounded UTF-8-safe JSON string preview, `truncated: true`, `originalBytes` and
`loggedBytes`; preview overhead also fits the configured cap. The surrounding
log envelope is separately constrained by the file-record limit. The actual
response consumed by the application or sent to clients is unchanged and read once.
For unsupported/error bodies with no reliable inspected size, the body is omitted
without fabricating an original size. An error-body inspection failure cannot
replace the original upstream HTTP error.

**Masking is not a DLP guarantee.** Arbitrary free text, unknown field names and
domain-specific confidential values can escape generic classification. For
production, explicitly set `LOG_LEVEL=info`, `LOG_HTTP_BODY=none`; body logging
requires approval under the organization's security/data governance policy.
Keep log access, platform export and retention appropriately restricted.

## Rotation, backpressure and failures

`RotatingFileWriter` implements native asynchronous pre-write rotation behind a
single FIFO Pino destination. `rotating-file-stream` 4.0.0 was evaluated: its write
path increments size, writes the chunk, then rotates at the threshold. That allows
overshoot, so it was not added. The bounded native writer guarantees the requested
pre-write semantics without another dependency or post-write threshold assumption.

The managed files are exactly `support-bot.log` and `.1`–`.4` (or the configured
basename), with `.1` newest archive. It counts full serialized UTF-8 bytes including
newline, deletes oldest first, closes handles before renames for Windows, and never
touches unrelated names. With defaults the cap is 5 MiB per file / 5 files / 25 MiB
total, **per instance**. Concurrent logger calls are serialized within that process.
The directory is created automatically (0700 on POSIX), files opened 0600, symlink
or non-file managed destinations rejected. Do not share one file set across processes.

On restart, recognized files over the new size/count cap are evicted, incomplete
final JSONL records truncated, malformed JSONL files evicted with a fixed diagnostic.
Successful records remain JSONL; partial writes attempt rollback before disabling
the file sink. Disk/I/O failures and abrupt process/filesystem failure cannot
guarantee durability; startup repair and fallback are best effort.

A record too large for a file is replaced by bounded `LOG_RECORD_TRUNCATED`
metadata **before either destination**, preserving stdout/file equivalence. The
FIFO has a hard 1 MiB byte budget, including the active write. Queue overflow drops
new records and emits a once-per-code safe `LOG_QUEUE_FULL` diagnostic; `logger.dropped`
tracks the count. A persistently blocked sink can therefore lose records, not grow
memory indefinitely or block a business request. Masking/serialization remain
bounded synchronous work; this is not a background CPU tracing worker.

Missing/unwritable directories, ENOSPC, rotation/write/fsync/close/stdout failures
produce fixed, nonrecursive stderr diagnostics without paths or raw errors.
The failed file sink is disabled for the process; file-only mode degrades to stdout.
Business results remain independent of logging. Repair permissions/disk capacity
and restart to re-enable the file sink. A broken stdout does not expose raw data.

## LLM response restriction

The existing OpenAI-compatible non-streaming Chat Completions request is retained.
The exact requested 2 MiB instruction is appended to the system prompt.
`max_tokens=2500`, temperature, model, JSON response format and diagnostic validation
remain unchanged; tokens are an additional prevention, not byte measurement.

Generated `choices[0].message.content` is measured with `Buffer.byteLength(...,
'utf8')` before acceptance, diagnosis parsing or response-body logging. Up to and
including 2097152 bytes is accepted; larger content yields controlled
`LLM_RESPONSE_TOO_LARGE` (HTTP 502). JSON is never silently truncated. The violation
is logged with safe byte metadata/error code, without its raw payload.

The LLM transport is also incrementally bounded at `6 * LLM_MAX_RESPONSE_BYTES +
65536` bytes to allow JSON escaping plus envelope overhead, and its reader is
cancelled on overflow. This intentionally raises the LLM-specific previous 1 MiB
wire cap to accommodate the requested 2 MiB **generated-content** cap. Analytics
and Management retain their existing 1 MiB wire cap. The generated-byte check is
independent of `LOG_HTTP_BODY_MAX_BYTES` and runs regardless of logging settings.
There is no existing SSE/provider streaming generation mode to instrument; none
is introduced. Reader cancellation is best effort and does not guarantee upstream
provider cancellation/billing behavior.

## Lifecycle and deployment

Existing initializing → ready → draining → stopped state and public `/healthz` /
`/readyz` remain unchanged. No active dependency probing is added. The existing
single SIGTERM/SIGINT controller drains immediately, stops new connections/work,
and waits for HTTP responses and accepted handlers, including final trace events
after client disconnect. Repeated signals do not restart the timer.

At completion/deadline it writes the final event, closes the logger to new records
and awaits FIFO/fsync/close for up to `min(1000, SHUTDOWN_TIMEOUT_MS)` extra ms.
Deadline expiry alone triggers `closeAllConnections`; exit is 0 on clean completion,
1 on timeout. Uncaught exceptions/unhandled rejections produce safe FATAL and exit
1 after the bounded flush; the process does not continue handling business work.
`SHUTDOWN_TIMEOUT_MS=90000` and OpenShift grace 105 seconds remain best-effort
operational budgets, not guarantees under SIGKILL/OOM, stalled event loops or I/O.

Local Linux/Windows: run the existing npm commands from the project root; `logs`
is created in the working directory. Set `LOG_DIR` in `.env` to a writable directory
or `LOG_DESTINATION=stdout` when files are unwanted. Renames close handles first;
Windows itself was not available for runtime validation.

OpenShift retains arbitrary non-root UID, read-only root filesystem, dropped ALL
capabilities, no privilege escalation and RuntimeDefault seccomp. The ConfigMap
sets `LOG_DIR=/var/log/support-bot`; Deployment adds a 32 MiB writable `emptyDir`
there without a fixed UID/GID or elevated privileges. SCC assigns volume access.
File logs survive a container restart within that Pod but are **ephemeral** when
the Pod is replaced/deleted. No PVC or external logging service is introduced.
Each replica needs its own directory/volume; never share a rotating file set.
Stdout retention is managed separately by the platform and is outside the local
25 MiB cap. See [deployment instructions](../deploy/openshift/README.md).

## Troubleshooting and security review

With the generated client response header, Linux examples (synthetic IDs):

```sh
rg '"requestId":"00000000-0000-4000-8000-000000000001"' logs/support-bot.log*
rg '"transactionRef":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"' logs/support-bot.log*
oc logs deployment/support-bot | rg '"event":"HTTP_UPSTREAM_ERROR"'
```

PowerShell equivalent: `Select-String -Path .\logs\support-bot.log* -Pattern '"requestId":"..."'`.
For missing bodies, check log level, body mode and `HTTP_BODY_OMITTED` reason; do
not add raw error/body debug prints. For missing files, inspect fixed stderr
diagnostics, directory permissions and free space; the request may still succeed.
`LOG_QUEUE_FULL` / `LOGGER_FLUSH_TIMEOUT` means delivery is incomplete, so check
sink throughput and reduce verbosity. Readiness does not assert log sink durability.

`.gitignore` excludes logs/rotations, local environment files, runtime data, local
secret/certificate directories, npm/AWS/SSH credential stores, private keys and
PKCS#12/JKS/keystore containers. `.env.example`, deployment templates, public
certificates and synthetic tests remain eligible for tracking. Current tracked-path
review found no generated logs/private credential artifacts; the only environment
candidate was the legitimate `.env.example`. No tracked files were removed and no
Git history was rewritten. TLS validation, proxy settings, authentication,
authorization and Pattern-Aware Sanitization were preserved.

When choosing a custom log directory inside the checkout, add its exact path to
local Git excludes or keep it outside the checkout; default ignore rules cannot
anticipate every operator-selected path and basename.

## Validation

The automated suite uses synthetic fixtures, mocked fetchers and loopback-only HTTP
listeners. New tests use isolated temporary directories; no normal `logs` directory
or real upstream credentials/APIs are used. Coverage includes level/destination
validation; immutable recursive/embedded masking; UTF-8 truncation; stdout/file
equivalence; strict rotation, retention/restart/concurrency; unsafe payloads;
sync/async tracing and error identity; concurrent request isolation; early HTTP
rejects/parser errors/aborts; actual SIGTERM; fatal exception/rejection; disk and
queue/flush failure; LLM boundary/multibyte/transport limits; and transaction-only
regressions.

Results:

| Check | Result |
| --- | --- |
| `npm run typecheck` | Passed |
| `npm run build` | Passed |
| `npm test` | 170 passed, 0 failed (124 baseline + 46 added cases) |
| OpenShift YAML | All seven files parsed; probe/security/grace/log-volume assertions passed |
| `node --check scripts/container-smoke.mjs` | Passed |
| Production image build | Passed, local `support-bot:wp31-review`, existing proxy/CA trust preserved |
| `node scripts/container-smoke.mjs support-bot:wp31-review 10000` | Passed: built-in/mounted policy, real HTTP analysis against local synthetic upstreams, masked JSONL files, retention bounds, SIGTERM, invalid policy startup rejection, runtime metadata/filesystem |
| Default smoke UID `1000770001` | Could not start: local OCI runtime returned `chown /dev/stdout: invalid argument` before Node; UID 10000 was used explicitly to fit runtime mapping |
| OpenShift SCC / live dependencies / Windows runtime | Not run; no cluster deployment or real Analytics/Management/LLM calls |

UID 10000 differs from image USER 1001 and has no required passwd entry; the smoke
retains read-only rootfs, dropped capabilities, no-new-privileges and a writable
log tmpfs. This validates application permissions for a different non-root UID,
not the unavailable high UID mapping or real OpenShift admission. All smoke
containers are cleaned up; the locally built review image is not published.

There is no lint script configured. YAML parse/unique-key validation covers all
seven OpenShift YAML files; additional assertions check probe paths, security
context, grace period and writable log-volume wiring. This is local manifest
validation, not cluster admission or API-schema validation.

Release follow-up: validate restricted SCC admission, volume ownership, cluster
egress and platform retention in the target OpenShift namespace; select approved
production logging overrides; perform organizational dependency/image scanning and
load testing. Real Analytics/Management/LLM were not contacted by automated tests.

## Changed files

Created:

- `src/observability/config.ts`, `src/observability/context.ts`,
  `src/observability/http.ts`, `src/observability/masking.ts`,
  `src/observability/tracing.ts`, `src/observability/transport.ts`: configuration,
  ALS, HTTP instrumentation, logging masker, spans,
  bounded asynchronous destinations/rotation.
- `src/llm.ts`: existing LLM call boundary with byte-limit enforcement.
- `test/logging.test.ts`, `test/http-observability.test.ts`,
  `test/llm-observability.test.ts`, `test/logger-lifecycle.test.ts`,
  `test/fatal-child.ts`: synthetic logging/reliability coverage.
- `docs/WP3.1-observability.md`: implementation report and operator reference.

Modified:

- `src/logger.ts`, `src/config.ts`, `src/app.ts`, `src/analyzer.ts`,
  `src/providers.ts`, `src/http.ts`, `src/runtime.ts`, `src/shutdown.ts`:
  integration at existing boundaries.
- `package.json`, `package-lock.json`: Pino dependency.
- `.env.example`, `.gitignore`, `README.md`, `deploy/openshift/README.md`,
  `deploy/openshift/configmap.yaml`, `deploy/openshift/deployment.yaml`:
  configuration, protection and deployment docs/volume.
- `scripts/container-smoke.mjs`: writable log tmpfs, JSONL/canary/retention checks,
  optional non-root UID argument for runtimes with a restricted UID mapping, cleanup.
- `test/observability.test.ts`, `test/operational-fixtures.ts`, `test/shutdown.test.ts`,
  `test/support.test.ts`, `test/transaction-analysis.test.ts`: async logger lifecycle and
  isolated stdout-only test configuration while retaining existing regressions.
