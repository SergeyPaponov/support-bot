import { configuredSecrets } from '../config.js';
import { currentApicTokens } from '../apic-auth.js';
import { getLogger } from '../observability/context.js';
import type { TransactionContext } from '../transaction/context-builder.js';
import type { EvidenceStore } from '../transaction/evidence.js';
import { validatePolicy, type Policy } from './policy.js';
import { Budget, type Limits } from './formats.js';
import { Dispatcher, type Fact } from './transaction-policy.js';
import { validateProjection, type SanitizedTransactionContext } from './safe-transaction.js';

type Input = {
  context: TransactionContext; evidence: EvidenceStore; policy: Policy;
  config: Parameters<typeof configuredSecrets>[0] & { LOG_ADDITIONAL_SENSITIVE_FIELDS?: string }; tokens?: readonly string[]; limits?: Limits;
};
type Result = { status: 'BLOCKED'; reason: 'LIMIT' | 'SAFETY_CHECK' } |
  { status: 'SANITIZED' | 'SANITIZED_WITH_OMISSIONS'; context: SanitizedTransactionContext };

// The final gate runs synchronously while the original two-pass registry is still live.
export function withDisclosure<T>(input: Input,
  use: (context: SanitizedTransactionContext, check: (text:string, structural?:boolean)=>void, retain:()=>ReturnType<Dispatcher["responseGuard"]>) => T): T {
  const { context: c, evidence: store } = input;
  if (!store.belongsTo(c)) throw new Error();
  const policy = validatePolicy(input.policy);
  const budget = new Budget(policy, input.limits);
  const secrets = [...new Set([...configuredSecrets(input.config), ...currentApicTokens(), ...input.tokens ?? []])];
  const dispatch = new Dispatcher(policy, budget, secrets, input.config.LOG_ADDITIONAL_SENSITIVE_FIELDS);
  try {
    const safe = projectBound(c, store, dispatch, budget, policy, secrets);
    let active = true;
    try {
      return use(safe, (text,structural) => {
        if (!active || dispatch.containsProtected(text,structural)) throw new Error('Disclosure blocked');
      }, () => {
        if (!active) throw new Error('Disclosure expired');
        return dispatch.responseGuard();
      });
    } finally { active = false; }
  } finally {
    dispatch.clear();
    secrets.length = 0;
  }
}

function projectBound(c: TransactionContext, store: EvidenceStore, dispatch: Dispatcher, budget: Budget,
  policy: Policy, secrets: string[]) {
  if (c.timeline.length + c.unverifiedEvents.length + c.excludedEvents.length > 1000) throw new RangeError();
  const confirmed = new Set(c.events.map(e => e.id));
  if (confirmed.size !== c.timeline.length || c.excludedEvents.some(id => confirmed.has(id))) throw new Error();
  const timeline = c.timeline.map(e => {
    budget.node(0);
    if (!confirmed.has(e.id) || e.correlationStatus !== 'CONFIRMED' || !store.original(e.id)) throw new Error();
    return {
      eventId: e.id, source: e.source, eventType: e.eventType, details: e.detailAvailability,
      httpStatus: e.httpStatus, certainty: e.statusCertainty,
      observations: e.statusObservations.map(o => ({
        field: o.field, semantics: o.semantics, candidates: o.statusCandidates,
      })),
      latency: e.latency.map(l => {
        const valid = l.field === 'duration_ms' && l.durationMs !== undefined && l.durationMs <= 86400000;
        if (!valid && l.durationMs !== undefined) dispatch.omit('DENIED');
        return { field: l.field, durationMs: valid ? l.durationMs : undefined,
          interpretation: !valid && l.durationMs !== undefined ? 'OMITTED' : l.interpretation };
      }),
    };
  });
  const limited = new Set(c.normalizationWarnings.filter(w => w.code === 'RAW_LIMIT').map(w => w.eventId));
  if (c.unverifiedEvents.length) dispatch.omit('UNVERIFIED');
  if (c.excludedEvents.length) dispatch.omit('CONFLICT');
  const evidence: { eventId: string; facts: Fact[] }[] = [];
  let processed = 0;
  for (const event of c.events) {
    if (event.correlationStatus !== 'CONFIRMED' || event.globalTransactionId !== c.transactionId) throw new Error();
    if (limited.has(event.id)) dispatch.omit('RAW_LIMIT');
    if (event.source === 'UNKNOWN') { dispatch.omit('DENIED'); continue; }
    const row = store.original(event.id)!;
    const facts: Fact[] = [];
    const metadata = {
      globalTransactionId: event.globalTransactionId, aceTransactionId: event.aceTransactionId,
      transactionId: row.transaction_id, orgId: row.org_id, catalogId: row.catalog_id,
      errorCode: row.error_code, errorMessage: row.error_message, uri: row.uri_path, method: row.request_method ?? row.http_method,
      apiVersion: row.api_version, service: row.service, provider: row.provider, caller: row.caller,
      returnCode: row.returnCode, step: row.step,
    };
    const selected = Object.fromEntries(Object.entries(metadata).filter(([, v]) => v != null));
    if (Object.keys(selected).length) dispatch.collect(selected, '/metadata', 'metadata', facts);
    if (!limited.has(event.id)) {
      for (const observation of event.latency) {
        const values = store.latency(observation);
        if (values) dispatch.collect({ [observation.field]: values }, '/latency', 'latency', facts);
      }
      const raw = typeof row._raw === 'string' ? [row._raw] : row._raw ?? [];
      const parsed = store.parsed(event.id);
      for (const text of raw) budget.input(text);
      if (raw.length !== parsed.length) {
        // Single XML, quoted JSON or restricted object only. Never retry invalid strict JSON.
        if (raw.length === 1 && /^\s*(?:<|"|\{\s*')/.test(raw[0]!)) {
          dispatch.collectRaw(raw[0], event.source, facts);
          processed++;
        } else {
          dispatch.omit('PARSE_FAILED');
          // Valid siblings of opaque raw parts still contribute to discovery, never to output.
          for (const object of parsed) dispatch.collectRaw(object, event.source, facts, false);
        }
      } else {
        for (const object of parsed) {
          dispatch.collectRaw(object, event.source, facts);
          processed++;
        }
      }
    }
    evidence.push({ eventId: event.id, facts });
  }
  dispatch.enforce(new Map(evidence.map(e => [e.facts,e.eventId])));
  const report = {
    status: dispatch.codes.size ? 'SANITIZED_WITH_OMISSIONS' : 'SANITIZED',
    discovery: dispatch.incomplete ? 'INCOMPLETE' : 'COMPLETE', detailsWithheld: dispatch.incomplete,
    policyVersion: policy.version, events: timeline.length, evidence: processed,
    ...dispatch.counts, warnings: [...dispatch.codes],
  };
  return validateProjection({
    schemaVersion: 'wp4.1', transactionRef: 'transaction:1', searchMode: c.searchMode, timeline,
    unverifiedEvents: c.unverifiedEvents.map(e => ({ eventId: e.id, source: e.source })),
    apicTransactions: c.apicTransactions.map(a => a.eventId),
    aceTransactions: c.aceTransactions.map((g, i) => ({ groupRef: 'ace:' + (i + 1), eventIds: g.eventIds })),
    errorEvents: c.errorEvents.map(e => ({ eventId: e.eventId,
      indicators: e.indicators.map(i => ({ type: i.type, field: i.field, certainty: i.certainty })) })),
    dataAvailability: c.dataAvailability, evidence: evidence.filter(e => e.facts.length), sanitizationReport: report,
  }, dispatch, secrets);
}

// Only immutable projections issued by this sanitizer have verified fact receipts.
// A structural copy cannot carry that provenance across a serialization boundary.
const issued = new WeakSet<object>();
export function isSanitizedTransaction(value: unknown): value is SanitizedTransactionContext {
  return typeof value === 'object' && value !== null && issued.has(value);
}

export function sanitizeTransaction(input: Input): Result {
  const start = performance.now(), logger = getLogger();
  logger?.emit('info', 'SANITIZATION_STARTED', { policyVersion: 1 });
  try {
    const context = withDisclosure(input, safe => safe);
    const report = context.sanitizationReport;
    logger?.emit('info', 'SANITIZATION_FINISHED', { durationMs: performance.now() - start, status: report.status,
      eventCount: report.events, redactions: report.redacted, omissions: report.dropped,
      warningCodes: report.warnings, limits: report.limits, policyVersion: report.policyVersion });
    issued.add(context);
    return { status: report.status, context };
  } catch (error) {
    const reason = error instanceof RangeError ? 'LIMIT' : 'SAFETY_CHECK';
    logger?.emit('error', 'SANITIZATION_FINISHED', { durationMs: performance.now() - start, status: 'BLOCKED', reason });
    return { status: 'BLOCKED', reason };
  }
}
