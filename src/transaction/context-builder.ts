import { correlate } from './links.js';
import type { Policy } from '../sanitization/policy.js';
import { parseApiReference } from '../api-identity.js';
import { ServiceError } from '../contracts.js';
import { getLogger } from '../observability/context.js';
import { eventLimit, type SplunkSearchMode } from '../splunk-search.js';
import type { SplunkResults } from '../splunk.js';
import { EvidenceStore } from './evidence.js';
import { normalizeEvent, type Mapping, type TransactionEvent, type Warning } from './event.js';
import { single, values } from './fields.js';

function identityState(events: TransactionEvent[]) {
  const names = new Set(events.flatMap(e => values(e.api?.api_name)));
  const versions = new Set(events.flatMap(e => values(e.api?.api_version)));
  for (const ref of events.flatMap(e => values(e.api?.api_ref))) {
    const parsed = parseApiReference(ref);
    if (parsed) { names.add(parsed.name); versions.add(parsed.version); }
  }
  const scopeConflict = ['org_id', 'org_name', 'catalog_id', 'catalog_name', 'api_ref']
    .some(key => new Set(events.flatMap(e => values(e.api?.[key]))).size > 1);
  if (scopeConflict || names.size > 1 || versions.size > 1) return 'AMBIGUOUS';
  return !names.size ? 'MISSING' : versions.size ? 'OBSERVED' : 'PARTIAL';
}

function chronological(a: TransactionEvent, b: TransactionEvent) {
  if (a.timestamp === b.timestamp) return a.originalPosition - b.originalPosition;
  if (!a.timestamp) return 1;
  if (!b.timestamp) return -1;
  return a.timestamp < b.timestamp ? -1 : 1;
}

export type SearchState = 'UNKNOWN' | 'INCOMPLETE' | 'TRUNCATED' | 'CHECKED';
export function buildTransactionContext(rows: SplunkResults, transactionId: string, mapping: Mapping,
  searchMode: SplunkSearchMode = 'error-details', searchState: SearchState = 'UNKNOWN', linkLimits?: Policy['limits'], local = false) {
  const start = performance.now();
  const limit = eventLimit.parse(mapping.SPLUNK_MAX_EVENTS);
  if (rows.length > limit) throw new ServiceError('LOG_LIMIT_EXCEEDED', `More than ${limit} Splunk events`, 422);
  const evidence = new EvidenceStore();
  const normalizationWarnings: Warning[] = [], correlationWarnings: Warning[] = [];
  const events: TransactionEvent[] = [], unverifiedEvents: TransactionEvent[] = [];
  const excludedEvents: string[] = [], ungroupedEvents: string[] = [];
  const groups = new Map<string, string[]>();
  const normalized = rows.map((row,i)=>normalizeEvent(row,i,transactionId,searchMode,mapping,evidence,normalizationWarnings));
  const searchIds = linkLimits ? correlate(normalized,evidence,transactionId,linkLimits,local) : [];
  for (const event of normalized) {
    if (event.correlationStatus !== 'CONFIRMED') {
      correlationWarnings.push({ eventId: event.id, code: event.correlationStatus });
      if (event.correlationStatus === 'UNVERIFIED') unverifiedEvents.push(event);
      else excludedEvents.push(event.id);
      continue;
    }
    events.push(event);
    if (event.source !== 'ACE') continue;
    const group = single(event.aceTransactionId);
    if (!group || !group.trim()) {
      ungroupedEvents.push(event.id);
      correlationWarnings.push({ eventId: event.id, code: 'UNGROUPED' });
    } else {
      if (!groups.has(group)) groups.set(group, []);
      groups.get(group)!.push(event.id);
    }
  }
  const apic = events.filter(e => e.source === 'APIC');
  const ace = events.filter(e => e.source === 'ACE');
  const apicTransactions = apic.map(e => ({ eventId: e.id, metadata: e.api }));
  const aceTransactions = Array.from(groups, ([aceTransactionId, eventIds]) => ({ aceTransactionId, eventIds }));
  const errorEvents = events.filter(e => e.errorIndicators.length)
    .map(e => ({ eventId: e.id, indicators: e.errorIndicators }));
  const timeline = events.slice().sort(chronological).map(({ api, originalStatus, originalTimestamp, ...event }) => event);
  const dataAvailability = {
    searchState, countState: rows.countState ?? 'UNKNOWN',
    upstreamCompleteness: searchState === 'CHECKED' ? 'UNKNOWN' : searchState,
    noResults: rows.length === 0, noConfirmedEvents: !events.length,
    apic: !!apic.length, ace: !!ace.length, apiIdentity: identityState(apic),
    unverified: !!unverifiedEvents.length, conflicts: !!excludedEvents.length, uncertainGrouping: !!ungroupedEvents.length,
    missingTimestamps: events.some(e => !e.timestamp),
    missingDetails: events.some(e => e.detailAvailability === 'MISSING' || e.detailAvailability === 'UNKNOWN'),
    omittedDetails: events.some(e => e.detailAvailability === 'OMITTED_BY_SEARCH_MODE'),
  };
  const warnings = [...normalizationWarnings, ...correlationWarnings];
  getLogger()?.emit('info', 'TRANSACTION_NORMALIZED', { durationMs: performance.now() - start,
    eventCount: rows.length, apicCount: apic.length, aceCount: ace.length, groupCount: groups.size,
    errorCount: errorEvents.length, warningCount: warnings.length, warningCodes: [...new Set(warnings.map(w => w.code))] });
  const context = { transactionId, searchMode, events, timeline, apicTransactions, aceTransactions,
    unknownSourceEvents: events.filter(e => e.source === 'UNKNOWN').map(e => e.id),
    ungroupedEvents, unverifiedEvents, excludedEvents, errorEvents, correlationWarnings, normalizationWarnings, dataAvailability };
  evidence.bind(context);
  return { evidence, context, searchIds };
}
export type TransactionContext = ReturnType<typeof buildTransactionContext>['context'];
