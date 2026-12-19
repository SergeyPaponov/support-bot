import type { SanitizedTransactionContext } from '../sanitization/safe-transaction.js';
import { isSanitizedTransaction } from '../sanitization/transaction-sanitizer.js';
import { planAnalysis } from './analysis-planner.js';
import { resultSchema, type AnalysisResult, type Category, type Classification, type Diagnosis,
  type Limitation, type Reason } from './contracts.js';

type Context = SanitizedTransactionContext;
type Event = Context['timeline'][number];
type Fact = Context['evidence'][number]['facts'][number];
type Specific = Exclude<Category,'UNKNOWN'>;

// Synthetic vocabulary only. Approval of a value on a different path is not a diagnostic rule.
const codes = new Map<string, Specific>([
  ['DEMO_VALIDATION','REQUEST_VALIDATION'], ['DEMO_FORMAT','REQUEST_FORMAT'],
  ['DEMO_AUTHN','AUTHENTICATION'], ['DEMO_AUTHZ','AUTHORIZATION'], ['DEMO_THROTTLE','RATE_LIMIT'],
  ['DEMO_ROUTE','ROUTING'], ['DEMO_REJECT','BUSINESS_REJECTION'], ['DEMO_MAPPING','TRANSFORMATION_OR_MAPPING'],
  ['DEMO_CONTRACT_MAPPING','TRANSFORMATION_OR_MAPPING'], ['DEMO_CONNECT','CONNECTIVITY'],
  ['DEMO_TIMEOUT','TIMEOUT'], ['DEMO_PROVIDER','PROVIDER_ERROR'], ['DEMO_INTERNAL','INTERNAL_TECHNICAL_ERROR'],
]);

function match(f: Fact): Specific | undefined {
  if (f.format !== 'json') return;
  if (f.templateId) return f.path === '/raw/message' && f.templateId === 'DEMO_REJECTION' ? 'BUSINESS_REJECTION' : undefined;
  if (f.path === '/raw/errorCode' && typeof f.value === 'string') return codes.get(f.value);
}

function hypothesis(category: Category, e: Event, consistent: boolean): Pick<Diagnosis,
  'suspectedOrigin'|'alternatives'|'rootCauseConfidence'> {
  const unknown = {suspectedOrigin:'UNKNOWN', rootCauseConfidence:'LOW'} as const;
  if (!consistent || category === 'UNKNOWN') return {...unknown, alternatives:[]};
  if (e.source === 'ACE' && (category === 'BUSINESS_REJECTION' || category === 'PROVIDER_ERROR' ||
      e.eventType === 'PROVIDER_RESPONSE')) {
    return {suspectedOrigin:'ACE_OR_BACKEND', alternatives:['ACE','BACKEND'],
      rootCauseConfidence:e.eventType === 'PROVIDER_RESPONSE' && category === 'PROVIDER_ERROR' ? 'MEDIUM' : 'LOW'};
  }
  if (category === 'TRANSFORMATION_OR_MAPPING' && e.source === 'ACE')
    return {suspectedOrigin:'ACE', alternatives:['BACKEND'], rootCauseConfidence:'LOW'};
  if (category === 'REQUEST_VALIDATION' || category === 'REQUEST_FORMAT')
    return {suspectedOrigin:'CLIENT', alternatives:[e.source === 'APIC' ? 'APIC' : 'ACE'], rootCauseConfidence:'LOW'};
  return {...unknown, alternatives:[]};
}

function inspectGroup(events: Event[], limits: Set<Limitation>) {
  const count = (type: Event['eventType']) => events.filter(e => e.eventType === type).length;
  const requests = count('PROVIDER_REQUEST'), responses = count('PROVIDER_RESPONSE');
  if (requests > responses) limits.add('MISSING_PROVIDER_RESPONSE');
  if (responses > requests) limits.add('MISSING_PROVIDER_REQUEST');
  const request = count('ACE_REQUEST') || count('ACE_HTTP_REQUEST');
  if (request && !count('ACE_RESPONSE')) limits.add('MISSING_ACE_RESPONSE');
  if (!request && count('ACE_RESPONSE')) limits.add('MISSING_ACE_REQUEST');
}

export function classifyTransaction(c: Context): Classification {
  if (!isSanitizedTransaction(c)) throw new TypeError('Expected an issued sanitized transaction');
  const a = c.dataAvailability;
  const metadataOnly = c.sanitizationReport.detailsWithheld || c.sanitizationReport.discovery === 'INCOMPLETE';
  const limits = new Set<Limitation>();
  if (!c.timeline.length) limits.add('NO_CONFIRMED_EVENTS');
  if (!a.apic) limits.add('NO_APIC');
  if (!a.ace) limits.add('NO_ACE');
  if (a.unverified) limits.add('UNVERIFIED_EVENTS');
  if (a.conflicts) limits.add('CORRELATION_CONFLICT');
  if (a.uncertainGrouping) limits.add('UNCERTAIN_GROUPING');
  if (a.missingDetails) limits.add('MISSING_DETAILS');
  if (a.missingTimestamps) limits.add('MISSING_TIMESTAMPS');
  if (a.searchState === 'INCOMPLETE' || a.searchState === 'TRUNCATED' || a.countState === 'PARTIAL')
    limits.add('SEARCH_INCOMPLETE');
  if (a.upstreamCompleteness !== 'CHECKED') limits.add('UPSTREAM_UNVERIFIED');
  if (metadataOnly) limits.add('DETAILS_WITHHELD');

  const groups = new Map<string,string>();
  const events = new Map(c.timeline.map(e => [e.eventId,e]));
  for (const group of c.aceTransactions) {
    for (const id of group.eventIds) groups.set(id,group.groupRef);
    inspectGroup(group.eventIds.map(id => events.get(id)!),limits);
  }
  const errors = new Map(c.errorEvents.map(e => [e.eventId,e.indicators]));
  const evidence = new Map((metadataOnly ? [] : c.evidence).map(e => [e.eventId,e.facts]));
  const observations: Classification['observations'] = [];
  const diagnoses: Diagnosis[] = [];
  // Compare APIC with grouped ACE observations, and ACE only within its own group.
  // Neither event order nor a repeated status establishes a causal direction.
  const gateway = new Set<number>();
  const downstream = new Set<number>();
  const repeated = new Map<string,Set<number>>();
  const seen = new Map<string,Set<number>>();
  for (const e of c.timeline) {
    if (e.certainty !== 'CONFIRMED' || e.httpStatus === undefined || e.httpStatus < 400) continue;
    if (e.source === 'APIC') { gateway.add(e.httpStatus); continue; }
    const group = groups.get(e.eventId);
    if (!group) continue;
    downstream.add(e.httpStatus);
    const statuses = seen.get(group) ?? new Set<number>();
    if (statuses.has(e.httpStatus)) {
      const duplicates = repeated.get(group) ?? new Set<number>();
      duplicates.add(e.httpStatus);
      repeated.set(group,duplicates);
    }
    statuses.add(e.httpStatus);
    seen.set(group,statuses);
  }
  let best = 0;
  const ranks: number[] = [];
  for (const e of c.timeline) {
    const {eventId,eventType,source} = e;
    const groupRef = groups.get(eventId);
    if (source === 'UNKNOWN') limits.add('UNKNOWN_SOURCE');
    if (source === 'ACE' && !groupRef) inspectGroup([e],limits);
    if (source === 'ACE' && eventType === 'UNKNOWN') limits.add('UNKNOWN_STEP');
    const location = eventType === 'PROVIDER_RESPONSE' ? 'PROVIDER_RESPONSE' : source;
    const indicators = errors.get(eventId) ?? [];
    const conflict = e.certainty === 'AMBIGUOUS' || indicators.some(i => i.type === 'CONFLICTING_STATUS');
    const reasons = new Set<Reason>();
    if (conflict) { limits.add('CONFLICTING_STATUS'); reasons.add('CONFLICTING_STATUS'); }
    const httpStatus = e.certainty === 'CONFIRMED' ? e.httpStatus : undefined;
    if (httpStatus !== undefined && httpStatus >= 400) {
      reasons.add('HTTP_ERROR');
      const echo = source === 'APIC' ? downstream.has(httpStatus) :
        groupRef && (gateway.has(httpStatus) || repeated.get(groupRef)?.has(httpStatus));
      if (echo) {
        limits.add('POSSIBLE_PROPAGATION');
        reasons.add('POSSIBLE_PROPAGATION');
      }
    }
    for (const o of e.observations) {
      if (o.semantics === 'REGEX') reasons.add('REGEX_STATUS');
      if (o.semantics === 'PROVIDER') reasons.add('PROVIDER_RETURN_CODE');
    }
    if (httpStatus !== undefined && httpStatus >= 200 && httpStatus < 300) reasons.add('HTTP_SUCCESS');
    for (const i of indicators) {
      if (i.certainty === 'CANDIDATE') reasons.add('CANDIDATE_INDICATOR');
      else if (i.type === 'ACE_ERROR_LOG_LEVEL') reasons.add('ACE_ERROR_LEVEL');
      else if (i.type === 'EXPLICIT_ERROR_MESSAGE') reasons.add('ERROR_MESSAGE_PRESENT');
    }
    const matches = new Map<Category,Pick<Diagnosis,'factIndex'|'contractRelevant'|'reasonCode'>>();
    for (const [factIndex,f] of (evidence.get(eventId) ?? []).entries()) {
      const category = match(f);
      if (!category) continue;
      const reasonCode = f.templateId ? 'APPROVED_TEMPLATE' : 'APPROVED_CODE';
      reasons.add(reasonCode);
      const contractRelevant = category === 'REQUEST_VALIDATION' || category === 'REQUEST_FORMAT' ||
        f.value === 'DEMO_CONTRACT_MAPPING';
      if (!matches.has(category) || contractRelevant) matches.set(category,{factIndex,reasonCode,contractRelevant});
    }
    observations.push({eventId,groupRef,eventType,location,statusCertainty:e.certainty,httpStatus,
      durationMs:e.latency.find(l=>l.interpretation === 'NORMALIZED')?.durationMs,reasonCodes:[...reasons]});
    if (!matches.size) {
      const reasonCode = reasons.has('ACE_ERROR_LEVEL') ? 'ACE_ERROR_LEVEL' : reasons.has('HTTP_ERROR') ? 'HTTP_ERROR' :
        reasons.has('ERROR_MESSAGE_PRESENT') ? 'ERROR_MESSAGE_PRESENT' : undefined;
      if (!reasonCode) {
        if (reasons.has('CANDIDATE_INDICATOR') || e.certainty === 'CANDIDATE') limits.add('CANDIDATE_ONLY');
        continue;
      }
      matches.set('UNKNOWN',{reasonCode,contractRelevant:false});
    }
    const consistent = !conflict && matches.size === 1;
    for (const [category,ref] of matches) {
      const direct = category !== 'UNKNOWN';
      const rank = (direct ? 6 : ref.reasonCode === 'ACE_ERROR_LEVEL' ? 4 : ref.reasonCode === 'HTTP_ERROR' ? 3 : 2)
        - (consistent ? 0 : 1);
      best = Math.max(best,rank);
      ranks.push(rank);
      diagnoses.push({eventId,category,...ref,observedLocation:location,strongest:false,
        categoryConfidence:direct && consistent ? 'HIGH' : 'LOW',
        observedLocationConfidence:location === 'UNKNOWN' || !consistent ? 'LOW' :
          ref.reasonCode === 'ERROR_MESSAGE_PRESENT' ? 'LOW' : 'HIGH',
        ...hypothesis(category,e,consistent)});
    }
  }
  diagnoses.forEach((d,i)=>{ d.strongest = ranks[i] === best; });
  const specific = new Set(diagnoses.map(d=>d.category).filter(k=>k !== 'UNKNOWN'));
  if (diagnoses.some(d=>d.category === 'UNKNOWN')) limits.add('NO_APPROVED_DIAGNOSIS');
  if (specific.size > 1) limits.add('MULTIPLE_CLASSIFICATIONS');
  const hasObservation = observations.some(o=>o.location !== 'UNKNOWN' && o.reasonCodes.includes('HTTP_SUCCESS'));
  const insufficient = !hasObservation || metadataOnly || limits.has('CONFLICTING_STATUS') ||
    limits.has('CANDIDATE_ONLY') || limits.has('SEARCH_INCOMPLETE');
  const outcome = diagnoses.length ? 'FAILURE_OBSERVED' : insufficient ? 'INSUFFICIENT_EVIDENCE' : 'NO_ERROR_OBSERVED';
  return {outcome,metadataOnly,apiIdentity:a.apiIdentity,observations,diagnoses,limitations:[...limits]};
}

export function analyzeTransaction(context: Context): AnalysisResult {
  const classification = classifyTransaction(context);
  return resultSchema.parse({...classification,analysisPlan:planAnalysis(classification)});
}
