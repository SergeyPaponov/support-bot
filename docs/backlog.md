# Review backlog

WP7 is COMPLETED. The owner accepted all seven findings as CLOSED following
static review of b25bb63cc7ceb296fbb556a77ccd6de479184d6f under WP7 Owner
Acceptance and Baseline Freeze. Reopen only with concrete regression evidence.
WP6 security approval remains unconfirmed. Production LLM traffic stays disabled.

| ID | Description | Severity | Affected component | Supporting evidence | Suggested future work package | Status |
|---|---|---|---|---|---|---|
| HIGH-01 | Centralized LLM release gate | HIGH | LLM | Independent review HIGH-01, src/llm/release.ts | WP7 regression monitoring only | CLOSED |
| MEDIUM-01 | Analytics enrichment | MEDIUM | ANALYTICS | Independent review MEDIUM-01, src/splunk-first.ts | WP7 regression monitoring only | CLOSED |
| MEDIUM-02 | Transaction field compatibility | MEDIUM | CORRELATION | Independent review MEDIUM-02, src/transaction/links.ts | WP7 regression monitoring only | CLOSED |
| LOW-01 | Deployment and smoke test updates | LOW | Deployment | Independent review LOW-01, scripts/container-smoke.mjs | WP7 regression monitoring only | CLOSED |
| HIGH-02.1 | Protected-value inspection coverage | HIGH | MANAGEMENT and SANITIZATION | Independent review HIGH-02.1, identity inspection in src/splunk-first.ts | WP7 regression monitoring only | CLOSED |
| HIGH-03.1 | Preservation of original status | HIGH | SPLUNK | Independent review HIGH-03.1, status projection in src/splunk-search.ts | WP7 regression monitoring only | CLOSED |
| MEDIUM-03.1 | Conflicting duplicate events | MEDIUM | CORRELATION | Independent review MEDIUM-03.1, event deduplication in src/splunk-first.ts | WP7 regression monitoring only | CLOSED |
