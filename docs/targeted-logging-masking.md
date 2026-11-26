# Targeted masking for diagnostic logs

Implemented on `feature/transaction-only-fixed-window`, from `e9d3fb0`.
This revision keeps the WP3.1/WP3.1.1 infrastructure and public API contracts while
replacing aggressive logging-only sanitization with targeted field masking.

## What remains visible

- Actual URL protocol, hostname, explicit port, full path and non-sensitive query
  parameters, preserving their original spelling/encoding and repeated parameters.
  Unknown routes, organization/catalog/API names and versions are not erased.
- Original upstream HTTP statuses, including 401/403/404/5xx; no-response transport
  failures still use `status: null`.
- Upstream response structure and non-sensitive fields, including `token_type`,
  `token_count`, `max_tokens`, `expires_in`, `authorization_status`, `url`,
  `hostname`, `errorCode` and `errorMessage`.
- Original exception messages, transport codes (including previously unlisted
  Node/Undici/TLS codes), causes, AggregateError children and complete stack traces
  when `LOG_INCLUDE_STACK=true`. Dependency/external frames are retained.

`errorCode` uses the root exception code, or the first available code in its cause
chain. Missing codes remain null instead of replacing available diagnostics with
`INTERNAL_ERROR`. `errorMessage`/`errorName` keep original values. Other native
properties appear under `errorDetails`, e.g. errno, syscall, hostname, port and
transport target address. A differing logical operation marker is retained as
`operationErrorCode`. Public REST error envelopes remain controlled and unchanged.

## What is masked

`src/observability/masking.ts` uses an explicit set of normalized field aliases.
Matching ignores case and common separators; it does not use broad substring
matching. Sensitive values become `***MASKED***`. Required aliases include:

```text
token, access_token, refresh_token, id_token, authorization,
proxy_authorization, user, username, password, client_secret,
api_key, cookie, set_cookie, private_key
```

Existing explicit credential/session aliases and personal/banking fields remain
protected: customer/user identifiers, personal names, contacts/postal addresses,
account/IBAN, card/PAN/CVV/CVC/PIN, national/passport/tax identifiers, routing and
bank codes, and transaction identifiers. Diagnostic `account_status`,
`customer_status`, `private_key_algorithm`, API references/names and similar
technical fields are not hidden merely because their names contain a sensitive word.
Transport target IPs are distinguished from customer/postal address fields.
`LOG_ADDITIONAL_SENSITIVE_FIELDS` still adds exact normalized aliases without
disabling mandatory rules.

URL handling changes only explicitly sensitive userinfo/query/fragment values,
including fields inside JSON-valued query parameters. It preserves scheme,
authority/port, path, fragment context and all unaffected query bytes. Even a
malformed/relative URL remains diagnostic text instead of a whole-URL placeholder.
Configured credential values are not used to guess that a URL host/path segment
is secret. As requested, opaque path identifiers remain visible; URL producers
should put sensitive query data under recognized fields or configured aliases.

Plain-text masking recognizes sensitive key/value assignments, quoted values,
Bearer/Basic credentials, PEM private keys, known standalone credential values
and recognizable personal contact/IBAN data. It preserves the surrounding prose.
Sensitive HTML/XML element contents and YAML literal/folded blocks are handled
without discarding non-sensitive neighboring content. Arbitrary JWT-looking text
and long numeric diagnostic identifiers are not blanket-masked.

The masker never applies Pattern-Aware Sanitization to logs. Its implementation,
policy and use for LLM analysis remain separate and unchanged.

## Unsafe content and body exclusions

Masking creates a copy. It does not mutate HTTP Response objects, parsed bodies,
application errors, headers or the data subsequently used by analysis. Streams
are consumed once by the existing HTTP helper; logging uses the same captured bytes.

Unsafe getters, cycles, non-JSON values, unsupported binary objects and excessive
inspection depth/size are omitted at the affected branch, with a local
`omittedReason`. Safe siblings and original field names remain. Native Error and
DOMException getters are handled explicitly; arbitrary getters and `toJSON` are
not executed. JSON embedded in a string keeps its original spelling if unchanged.

Response body logging supports JSON and readable UTF-8 text, HTML, YAML and form
responses, including structurally valid JSON mislabeled as an octet-stream download.
Other binary formats, invalid UTF-8/control-byte data and unsupported
streaming content remain metadata-only with a reason. Existing 1 MiB HTTP body
inspection and 64 KiB default masked-log body limits remain. Truncation counts
masked serialized UTF-8 bytes and does not alter actual response bodies.

APIC authentication request/response bodies are **always excluded**, even at
TRACE and even if an exception carries copies under request/response body/data
properties. Auth-body fragments in exception messages are omitted locally with a
reason; the original failure description, code, status, cause and frame context
remain available. HTTP request-body copies (including LLM prompts) are omitted
from exception metadata for all upstreams. Ordinary non-auth upstream response
data remains visible after targeted masking.

Privacy does not rely on replacing whole messages, URLs or payloads. This is still
not a universal DLP guarantee for arbitrary encodings, unknown field names or
domain-specific confidential free text. Production body logging should follow the
existing security/data-governance policy; recommended overrides remain
`LOG_LEVEL=info`, `LOG_HTTP_BODY=none`.

## Example

Synthetic input:

```json
{"url":"https://user:secret@APIC.example:9443/api/catalogs/dev/internal/apis/payments:1.0/document?limit=100&access_token=secret","status":403,"token_type":"Bearer","errorCode":"ORIGINAL_TLS_CODE","errorMessage":"Certificate expired; username=alice; retry unavailable"}
```

Log representation:

```json
{"url":"https://***MASKED***:***MASKED***@APIC.example:9443/api/catalogs/dev/internal/apis/payments:1.0/document?limit=100&access_token=***MASKED***","status":403,"token_type":"Bearer","errorCode":"ORIGINAL_TLS_CODE","errorMessage":"Certificate expired; username=***MASKED***; retry unavailable"}
```

Query by generated requestId and then inspect `HTTP_UPSTREAM_ERROR`,
`HTTP_RESPONSE_BODY_IN`, `FUNCTION_ERROR` and their `cause`/`errorDetails` fields.
Body records require DEBUG plus the existing `LOG_HTTP_BODY` mode; error metadata
remains available at ERROR regardless of body mode. Re-throwing the same error
does not redundantly print its full details at every boundary; wrapper causes are
retained so the original failure remains traceable.

## Unchanged requirements

- Pino JSONL, default DEBUG, AsyncLocalStorage request/span correlation, stdout /
  file equivalence, bounded 1 MiB queue and logger shutdown flush.
- Strict pre-write 5 MiB/file × 5 files / 25 MiB per-instance retention.
- Existing body logging modes/limits and 2 MiB LLM generated-response restriction.
- Dynamic APIC password grant, one shared lazy cache, TTL/buffer/single-flight and
  exactly one conditional resource-401 retry; no static token fallback.
- Transaction-only request, exact 14-day window, API identity/version/scope,
  genuine transaction-not-found HTTP 404, sanitization/analysis/response contracts.
- Health/readiness/draining, graceful shutdown budget, OpenShift security settings,
  TLS/proxy trust configuration and dependency versions.

## Validation

The complete suite includes 232 existing cases and 16 new targeted regressions.
`npm run typecheck`, `npm run build` and `npm test` pass: **248 passed, 0 failed**.
New coverage includes all required sensitive aliases, non-sensitive metadata,
exact URL preservation, URL credentials, original errors/statuses/causes/stacks,
partial omissions, text response formats, one-time stream consumption, body
immutability, auth/request-body exclusions and identical stdout/file records.

The local production image builds and
`node scripts/container-smoke.mjs support-bot:targeted-logging-review 10000` passes
against synthetic loopback HTTPS authentication and mock Analytics/Management/LLM.
The smoke retains non-root UID, read-only rootfs, writable logs, both sanitization
policies, lazy shared APIC authentication and clean SIGTERM. No real APIC, live
credentials or OpenShift deployment was used. Cluster SCC admission and Windows
runtime were not tested. No dependencies, manifests or environment variables were
added. Build success alone is not claimed as live integration readiness.

## Files

Created:

- `src/observability/errors.ts`: descriptor-based diagnostic projection and HTTP
  body privacy markers, without mutating exceptions.
- `test/targeted-masking.test.ts`: targeted diagnostic/privacy regression tests.
- `docs/targeted-logging-masking.md`: current policy and implementation report.

Modified:

- `src/observability/masking.ts`, `src/logger.ts`, `src/observability/context.ts`:
  exact fields, URL/text behavior, partial omissions and original error details.
- `src/http.ts`, `src/contracts.ts`, `src/apic-auth.ts`: preserve internal causes,
  original diagnostics and auth-body privacy; public responses remain unchanged.
- `src/providers.ts`: stop treating API identity metadata as logging secrets.
- `src/observability/http.ts`, `src/runtime.ts`: retain original parser/startup errors.
- `test/logging.test.ts`, `test/http-observability.test.ts`,
  `test/logger-lifecycle.test.ts`, `test/observability.test.ts`,
  `test/transaction-analysis.test.ts`: replace obsolete generic-error/hidden-URL
  expectations while retaining actual credential/banking/security assertions.
- `README.md`, `deploy/openshift/README.md`, `docs/WP3.1-observability.md`,
  `docs/APIC-dynamic-authentication.md`: current diagnostic policy and cross-references.
