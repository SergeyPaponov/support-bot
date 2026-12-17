import { z } from 'zod';
import { durationFields } from '../transaction/evidence.js';
import { formats } from './formats.js';
import { warnings, type Dispatcher } from './transaction-policy.js';

const id = z.string().regex(/^splunk:[1-9]\d{0,3}$/);
const integer = z.number().int().nonnegative().safe();
const code = z.number().int().min(100).max(599);
const source = z.enum(['APIC','ACE','UNKNOWN']);
const state = z.enum(['UNKNOWN','INCOMPLETE','TRUNCATED','CHECKED']);
const fact = z.object({
  path: z.string().max(256), positions: z.array(integer).max(24), format: z.enum(formats),
  value: z.union([z.string().max(96), z.number().int().safe(), z.boolean(), z.null()]),
}).strict();
const entry = z.object({
  eventId: id, source, eventType: z.enum(['APIC_TRANSACTION','ACE_HTTP_REQUEST','ACE_REQUEST','PROVIDER_REQUEST',
    'PROVIDER_RESPONSE','ACE_RESPONSE','UNKNOWN']),
  details: z.enum(['AVAILABLE','OMITTED_BY_SEARCH_MODE','MISSING','UNKNOWN']),
  httpStatus: code.optional(), certainty: z.enum(['CONFIRMED','AMBIGUOUS','CANDIDATE','UNKNOWN']),
  observations: z.array(z.object({
    field: z.enum(['status','status_code','returnCode','raw_return_code','raw_status_code']),
    semantics: z.enum(['REGEX','HTTP','PROVIDER','DERIVED']), candidates: z.array(code).max(500),
  }).strict()).max(5),
  latency: z.array(z.object({
    field: z.enum(durationFields), durationMs: z.number().finite().min(0).max(86400000).optional(),
    interpretation: z.enum(['STRUCTURED','CONFLICT','UNKNOWN_UNIT','INVALID','NORMALIZED','OMITTED']),
  }).strict()).max(4),
}).strict();
const availability = z.object({
  searchState: state, upstreamCompleteness: state, countState: z.enum(['MATCHED','MISSING','PARTIAL','EMPTY','UNKNOWN']),
  apiIdentity: z.enum(['AMBIGUOUS','MISSING','OBSERVED','PARTIAL']),
  noResults: z.boolean(), noConfirmedEvents: z.boolean(), apic: z.boolean(), ace: z.boolean(), unverified: z.boolean(),
  conflicts: z.boolean(), uncertainGrouping: z.boolean(), missingTimestamps: z.boolean(), missingDetails: z.boolean(),
  omittedDetails: z.boolean(),
}).strict();
const schema = z.object({
  schemaVersion: z.literal('wp4.1'), transactionRef: z.literal('transaction:1'), searchMode: z.enum(['error-details','full-details']),
  timeline: z.array(entry).max(1000), unverifiedEvents: z.array(z.object({ eventId: id, source }).strict()).max(1000),
  apicTransactions: z.array(id), aceTransactions: z.array(z.object({
    groupRef: z.string().regex(/^ace:[1-9]\d{0,3}$/), eventIds: z.array(id).nonempty(),
  }).strict()),
  errorEvents: z.array(z.object({ eventId: id, indicators: z.array(z.object({
    type: z.enum(['POSSIBLE_HTTP_ERROR','HTTP_CLIENT_ERROR','HTTP_SERVER_ERROR','ACE_ERROR_LOG_LEVEL',
      'SPL_ERROR_FLAG','EXPLICIT_ERROR_CODE','EXPLICIT_ERROR_MESSAGE','CONFLICTING_STATUS']),
    certainty: z.enum(['OBSERVED','CANDIDATE']),
  }).strict()).max(20) }).strict()),
  evidence: z.array(z.object({ eventId: id, facts: z.array(fact) }).strict()),
  dataAvailability: availability,
  sanitizationReport: z.object({
    status: z.enum(['SANITIZED','SANITIZED_WITH_OMISSIONS']), policyVersion: z.literal(1),
    events: integer, evidence: integer, retained: integer, redacted: integer, dropped: integer,
    pseudonymized: integer, failures: integer, limits: integer, unsupported: integer, warnings: z.array(z.enum(warnings)),
  }).strict(),
}).strict().brand<'SanitizedTransaction'>();
export type SanitizedTransactionContext = z.infer<typeof schema>;

// Accept only the explicit projection constructed by the sanitizer. No source object is returned.
export function validateProjection(projection: unknown, dispatcher: Dispatcher, secrets: string[]): SanitizedTransactionContext {
  const out = schema.parse(projection);
  const ids = new Map(out.timeline.map(e => [e.eventId, e.source]));
  const grouped = out.aceTransactions.flatMap(group => group.eventIds);
  const refs = [...ids.keys(), ...out.unverifiedEvents.map(e => e.eventId)];
  if (ids.size !== out.timeline.length || new Set(refs).size !== refs.length ||
      new Set(grouped).size !== grouped.length || grouped.some(k => ids.get(k) !== 'ACE') ||
      out.apicTransactions.some(k => ids.get(k) !== 'APIC') ||
      out.errorEvents.some(e => !ids.has(e.eventId)) ||
      out.evidence.some(e => !ids.has(e.eventId) || !e.facts.every(f => dispatcher.valid(f)))) throw new Error();
  const text = JSON.stringify(out);
  if (Buffer.byteLength(text) > dispatcher.budget.limits.outputBytes) throw new RangeError();
  if (secrets.some(s => s && text.includes(s)) || /\b(?:Bearer|Basic)\s+|-----BEGIN .*PRIVATE KEY/i.test(text)) throw new Error();
  return out;
}
