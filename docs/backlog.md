# Review backlog

WP7 is PAUSED. Evidence for each row is the owner's latest independent review
summary supplied with GOV-001, section 10, for the technical snapshot
01931c1255367e8753379699cb90d4d5fbd61a58. Static acceptance applies to the
individual finding only. No final work-package or security acceptance is implied.
Do not reopen statically accepted findings without new evidence of regression.
Pending items need separate authorization before reproduction or remediation.

| ID | Description | Severity | Affected component | Supporting evidence | Suggested future work package | Status |
|---|---|---|---|---|---|---|
| HIGH-01 | Centralized LLM release gate | HIGH | LLM | Independent review HIGH-01, src/llm/release.ts | WP7 regression monitoring only | STATICALLY_ACCEPTED |
| MEDIUM-01 | Analytics enrichment | MEDIUM | ANALYTICS | Independent review MEDIUM-01, src/splunk-first.ts | WP7 regression monitoring only | STATICALLY_ACCEPTED |
| MEDIUM-02 | Transaction field compatibility | MEDIUM | CORRELATION | Independent review MEDIUM-02, src/transaction/links.ts | WP7 regression monitoring only | STATICALLY_ACCEPTED |
| LOW-01 | Deployment and smoke test updates | LOW | Deployment | Independent review LOW-01, scripts/container-smoke.mjs | WP7 regression monitoring only | STATICALLY_ACCEPTED |
| HIGH-02.1 | Protected-value inspection coverage | HIGH | MANAGEMENT and SANITIZATION | Independent review HIGH-02.1, identity inspection in src/splunk-first.ts | WP7 after owner authorization | PENDING_REPRODUCTION_AND_REMEDIATION |
| HIGH-03.1 | Preservation of original status | HIGH | SPLUNK | Independent review HIGH-03.1, status projection in src/splunk-search.ts | WP7 after owner authorization | PENDING_REPRODUCTION_AND_REMEDIATION |
| MEDIUM-03.1 | Conflicting duplicate events | MEDIUM | CORRELATION | Independent review MEDIUM-03.1, event deduplication in src/splunk-first.ts | WP7 after owner authorization | PENDING_REPRODUCTION_AND_REMEDIATION |
