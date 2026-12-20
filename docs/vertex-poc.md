# Vertex Connector TEST runbook

Production and legacy transports stay closed. This procedure requires independent
security and data-transfer approval for the exact deployment, image, endpoint,
policy and transaction. Run it in the operator's authorized TEST environment only.

## Prepare the TEST pod

Use an immutable image. Have the deployment controller independently attest its
actual Git revision and deployment name in a read-only identity volume. Restrict
volume creation and updates to trusted operators. Never mount either volume in
production. Use Linux with /proc, a non-root process, root-owned regular files
(mode 0444 or 0440), and read-only mounts. Do not use subPath for rotating files.
The process checks the mounted identity against the release. It cannot attest
the image itself. Verify the image digest and deployment labels before access.

Mount /run/support-bot-identity/identity.json with the following fields, replacing
the example revision with the deployed implementation SHA.

```json
{"environment":"TEST","deployment":"support-bot-test","revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
```

Supply LLM_API_KEY through an OpenShift Secret as the entire Authorization
value. No prefix is added. Keep server and upstream credentials in separate
Secrets. Apply these TEST overrides before starting Node, initially disabled.

```dotenv
LLM_MODE=disabled
LLM_URL=https://aiplatform.connector.local/api/connectors/example-id
LLM_TEST_RELEASE_FILE=/run/support-bot-test/release.json
DATA_POLICY_FILE=/run/support-bot-test/policy.json
LLM_TIMEOUT_MS=60000
LLM_MAX_RESPONSE_MB=2
LLM_MAX_RESPONSE_BYTES=2097152
LOG_HTTP_BODY=none
NODE_EXTRA_CA_CERTS=/run/corporate-ca/ca.pem
```

Use the approved full URL. Keep TLS and hostname verification on. Supply the
corporate CA bundle at startup. Omit one size variable or make them agree
exactly. One MiB equals 1048576 bytes. The generated UTF-8 ceiling is 2097152
bytes. Transport processing stops above six times the configured limit plus
65536 bytes. There is no retry or redirect.

## Approve disclosure separately

The standard policy lacks transactionRules. The default WP6 projection uses
synthetic event IDs, source, step, certainty and confirmed HTTP status. It
withholds latency, service, messages, codes, categories, mismatch, validation
and specification constraints. Base64 offers no confidentiality.

Prepare a separate complete copy of the standard policy outside Git. For a
synthetic trial only, propose the following transactionRules to the reviewer.
Use only independently approved literal codes and fixed redaction templates.

```json
[
  {"path":"/raw","action":"sanitize_nested"},
  {"path":"/raw/errorCode","action":"allow","format":"json","values":["DEMO_TEST"]},
  {"path":"/raw/message","action":"sanitize_template","format":"json","templateId":"DEMO_FORMAT","template":"Failure {account}","parameters":[{"name":"account","action":"redact"}]}
]
```

Mount the approved full policy as policy.json beside release.json. The example
below is expired by design. Replace all sample values. Use the same deployment
and revision as the independent identity. Match the exact configured source
origins, tenant, indexes and APIC_TRANSACTION_FIELD. Keep the grant short-lived.
Use disclosure {} and rules [] for a timeline-only trial. For further evidence,
review both policy and release. Approve only non-sensitive contract field names.

```json
{
  "environment":"TEST","deployment":"support-bot-test",
  "revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "endpoint":"https://aiplatform.connector.local/api/connectors/example-id",
  "expiresAt":"2025-01-01T00:00:00Z",
  "field":"global_transaction_id","transactionSha256":"REPLACE","policySha256":"REPLACE",
  "splunk":"https://splunk.example","apicIndex":"api","aceIndex":"ace",
  "platform":"https://apic.example","org":"dev","catalog":"internal",
  "disclosure":{"details":[{"path":"/raw/errorCode","kind":"CODE"},{"path":"/raw/message","kind":"MESSAGE"}],
    "categories":["REQUEST_VALIDATION"],"validation":true,"structure":true,"constraintFields":["demoField"]},
  "rules":[{"source":"APIC","eventType":"APIC_TRANSACTION","path":"/raw/errorCode","format":"json",
    "code":"DEMO_TEST","category":"REQUEST_VALIDATION","contractRelevant":true}]
}
```

Compute lowercase SHA-256 over the exact UTF-8 transaction ID without a newline
and over the exact policy file bytes. Protect hashes as sensitive metadata.
Use a restricted operator shell with tracing disabled. Do not put IDs in history.

```bash
set +x
read -rs -p 'Approved transaction ID ' TX_ID
printf '%s' "$TX_ID" | sha256sum
sha256sum /run/support-bot-test/policy.json
```

## Verify and execute

1. Review the decoded synthetic attachments in an isolated test harness using
   the approved policy. Check both text/plain files, permitted observations,
   redactions and projected constraints. Reject original IDs, raw bodies,
   customer data, instructions, credentials and complete specifications.
   Never enable body logging for this inspection.
2. Start with an innocuous synthetic transaction in TEST. With disabled mode
   expect LLM_RELEASE_PENDING and zero connector attempts. After approval,
   mount its grant, set LLM_MODE=test and restart the TEST deployment. Use
   the same command below to check connector connectivity through WP6.
3. Verify the TEST origin and trust chain. Set BOT_ORIGIN to the approved
   HTTPS support-bot origin. Supply SERVER_API_KEY securely in the operator
   shell. Inspect results only on a restricted console. Do not archive raw output.

```bash
set -o pipefail
printf '%s' "$TX_ID" | jq -Rs '{transaction_id:.}' |
  curl --silent --show-error --fail --proto '=https' --max-time 180 \
    --cacert "$NODE_EXTRA_CA_CERTS" --header @<(printf 'Authorization: Bearer %s\n' "$SERVER_API_KEY") \
    -H 'Content-Type: application/json' --data-binary @- "$BOT_ORIGIN/api/analyze" |
  jq '{analysis,warnings,sources}'
unset TX_ID
```

4. Expect deterministic observations first and supplementary hypotheses in a
   separate section. Verify references against approved timeline or proof IDs.
   Check LLM_GATE_DECISION, HTTP_REQUEST_OUT, HTTP_RESPONSE_IN, duration,
   DIAGNOSTIC validateResponse and any LLM_RESPONSE_LIMIT. A pending, blocked,
   failed or oversized warning means no validated recommendation was returned.
   Treat every model suggestion as untrusted. Never execute generated commands.
5. Only after the synthetic trial and written transfer approval, replace the
   grant for **one** authorized real transaction, verify the mounted contents
   and repeat the command once. Each outbound capability is single-use, but
   the grant permits repeated analyses of that ID until revoked or expired.
   Restrict inbound access accordingly. Local ID searches require a verified
   global bridge. Missing explicit ownership or conflicting evidence can block
   disclosure while preserving local findings.
6. To stop immediately, deny connector egress and revoke the grant. Set
   LLM_MODE=disabled, restart TEST pods, verify zero attempts and remove TEST
   mounts and overrides. Allow for volume propagation and in-flight requests.
   Restart after changing the policy, which is loaded at startup.

For subsequent approved trials separate an APIC HTTP 400 contract violation
from a business rejection, and an ACE HTTP 500 failure from a backend outage.
Issue a new scoped grant for each case.
