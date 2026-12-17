import { apiFields, type SplunkSearchMode } from '../splunk-search.js';
import type { SplunkRow } from '../splunk.js';
import type { Config } from '../config.js';
import { EvidenceStore, object, durationFields } from './evidence.js';
import { observeStatuses, normalizeField, single, utc, values, type Field } from './fields.js';

export type Mapping = Pick<Config, 'SPLUNK_INDEX_ACE' | 'SPLUNK_INDEX_APIC'> & Partial<Pick<Config, 'SPLUNK_MAX_EVENTS'>>;
export type Warning = { eventId: string; code: string; field?: string };
type AceStep = 'ACE_HTTP_REQUEST' | 'ACE_REQUEST' | 'ACE_RESPONSE' | 'PROVIDER_REQUEST' | 'PROVIDER_RESPONSE';
const steps = new Map<string, AceStep>([
  ['HttpRequest', 'ACE_HTTP_REQUEST'], ['Request', 'ACE_REQUEST'], ['Response', 'ACE_RESPONSE'],
  ['ToProvider', 'PROVIDER_REQUEST'], ['FromProvider', 'PROVIDER_RESPONSE'],
  ['ToProviderPS10', 'PROVIDER_REQUEST'], ['FromProviderPS10', 'PROVIDER_RESPONSE'],
] as const);
type Indicator = 'POSSIBLE_HTTP_ERROR' | 'HTTP_CLIENT_ERROR' | 'HTTP_SERVER_ERROR' | 'ACE_ERROR_LOG_LEVEL' | 'SPL_ERROR_FLAG' |
  'EXPLICIT_ERROR_CODE' | 'EXPLICIT_ERROR_MESSAGE' | 'CONFLICTING_STATUS';

export function normalizeEvent(row: SplunkRow, position: number, requested: string, mode: SplunkSearchMode,
  config: Mapping, evidence: EvidenceStore, warnings: Warning[]) {
  const id = 'splunk:' + (position + 1);
  const warn = (code: string, field?: string) => warnings.push({ eventId: id, code, field });
  const raw = evidence.add(id, row, warn);
  const records = raw.flatMap(r => [r, object(r.event)]);
  const common = records.map(r => object(r.commonData));
  function field(key: keyof SplunkRow, rawKey: string = key, commonKey?: string): Field {
    const result = normalizeField(row[key], ...records.map(r => r[rawKey]),
      ...common.map(c => commonKey ? c[commonKey] : undefined));
    if (Array.isArray(result)) warn('AMBIGUOUS_FIELD', key);
    return result;
  }
  const index = single(normalizeField(row.index));
  const source = !index || config.SPLUNK_INDEX_ACE === config.SPLUNK_INDEX_APIC ? 'UNKNOWN' as const :
    index === config.SPLUNK_INDEX_APIC ? 'APIC' as const : index === config.SPLUNK_INDEX_ACE ? 'ACE' as const : 'UNKNOWN' as const;
  if (source === 'UNKNOWN') warn('UNKNOWN_SOURCE');
  const globalTransactionId = field('global_transaction_id', 'global_transaction_id', 'globalTransactionId');
  const correlationStatus = !globalTransactionId ? 'UNVERIFIED' as const :
    globalTransactionId === requested ? 'CONFIRMED' as const : 'CONFLICT' as const;
  const aceTransactionId = source === 'ACE' ? field('ace_transaction_id', 'ace_transaction_id', 'transactionId') : undefined;
  const originalStep = field('step', 'step', 'event');
  const eventType: AceStep | 'APIC_TRANSACTION' | 'UNKNOWN' = source === 'APIC' ? 'APIC_TRANSACTION' : source === 'ACE' ?
    steps.get(single(originalStep) ?? '') ?? 'UNKNOWN' : 'UNKNOWN';
  if (eventType === 'UNKNOWN') warn('UNKNOWN_STEP');

  const exact = field('exact_time', 'exact_time', 'timestamp');
  const exactUtc = utc(exact);
  if (exact && !exactUtc) warn('INVALID_TIME', 'exact_time');
  const timestamp = exactUtc ?? utc(normalizeField(row._time));
  if (!timestamp) warn(row._time == null && !exact ? 'MISSING_TIME' : 'INVALID_TIME', '_time');
  const timestampSource = exactUtc || (row._time == null && exact) ? 'exact_time' : '_time';

  const explicit = field('status_code');
  const returns = field('returnCode');
  const http = observeStatuses({
    status_code: explicit, raw_status_code: normalizeField(row.raw_status_code),
    returnCode: returns, raw_return_code: normalizeField(row.raw_return_code), status: normalizeField(row.status),
  });
  if (http.invalidStatus) warn('INVALID_STATUS');
  if (http.providerReturnCodes && http.httpStatus === undefined) warn('UNVERIFIED_RETURN_CODE');
  const logLevel = field('log_level', 'log_level', 'logLevel');
  const flag = normalizeField(row.is_error);
  if (Array.isArray(flag)) warn('AMBIGUOUS_FIELD', 'is_error');
  const errorIndicators: { eventId: string; type: Indicator; field: string; certainty: 'OBSERVED' | 'CANDIDATE' }[] = [];
  function indicator(type: Indicator, field: string, certainty: 'OBSERVED' | 'CANDIDATE' = 'OBSERVED') {
    errorIndicators.push({ eventId: id, type, field, certainty });
  }
  if (http.statusCandidates.length > 1) {
    warn('CONFLICTING_STATUS', 'status');
    indicator('CONFLICTING_STATUS', 'statusObservations');
  }
  for (const observation of http.statusObservations) {
    if (observation.semantics === 'DERIVED') continue;
    const errors = observation.statusCandidates.filter(code => code >= 400);
    if (observation.semantics === 'PROVIDER' || observation.semantics === 'REGEX') {
      if (errors.length) indicator('POSSIBLE_HTTP_ERROR', observation.field, 'CANDIDATE');
      continue;
    }
    const certainty = http.httpStatus === undefined ? 'CANDIDATE' : 'OBSERVED';
    if (errors.some(code => code < 500)) indicator('HTTP_CLIENT_ERROR', observation.field, certainty);
    if (errors.some(code => code >= 500)) indicator('HTTP_SERVER_ERROR', observation.field, certainty);
  }
  if (source === 'ACE' && values(logLevel).includes('Error')) indicator('ACE_ERROR_LOG_LEVEL', 'log_level');
  if (values(flag).includes('1')) indicator('SPL_ERROR_FLAG', 'is_error', 'CANDIDATE');
  if (values(field('error_code', 'errorCode')).some(v => v.trim())) indicator('EXPLICIT_ERROR_CODE', 'error_code', 'CANDIDATE');
  if (values(field('error_message', 'errorMessage')).some(v => v.trim())) indicator('EXPLICIT_ERROR_MESSAGE', 'error_message');
  const available = typeof row._raw === 'string' ? !!row._raw : row._raw?.some(Boolean);
  const detailAvailability: 'AVAILABLE' | 'MISSING' | 'OMITTED_BY_SEARCH_MODE' | 'UNKNOWN' = available ? 'AVAILABLE' : mode === 'full-details' || flag === '1' ? 'MISSING' :
    flag === '0' ? 'OMITTED_BY_SEARCH_MODE' : 'UNKNOWN';

  const api = source === 'APIC' ? Object.fromEntries(apiFields.map(k => [k, field(k)])) : undefined;
  const latency = durationFields.flatMap(key => {
    const originals = [row[key], ...records.map(r => r[key]), ...common.map(c => c[key])]
      .filter(value => value != null && value !== '');
    if (!originals.length) return [];
    const reference = evidence.retainLatency(id, key, originals);
    const structured = originals.some(v => typeof v === 'object' &&
      (!Array.isArray(v) || v.some(item => typeof item === 'object')));
    const v = normalizeField(...originals);
    const number = single(v);
    const known = key === 'duration_ms';
    const durationMs = known && !structured && number && /^\d+(\.\d+)?$/.test(number) &&
      Number(number) <= Number.MAX_SAFE_INTEGER ? Number(number) : undefined;
    if (Array.isArray(v)) warn('AMBIGUOUS_FIELD', key);
    const interpretation = structured ? 'STRUCTURED' : Array.isArray(v) ? 'CONFLICT' :
      !known ? 'UNKNOWN_UNIT' : durationMs === undefined ? 'INVALID' : 'NORMALIZED';
    return [{ ...reference, unit: known ? 'ms' : undefined, durationMs, interpretation }];
  });
  return { id, originalPosition: position, source, originalStep, eventType, correlationStatus, globalTransactionId,
    aceTransactionId, timestamp, timestampSource, originalTimestamp: timestampSource === '_time' ? row._time : row.exact_time ?? exact,
    caller: field('caller', 'caller', 'caller'), service: field('service', 'service', 'serviceName'),
    provider: field('provider', 'providerSystem'), logLevel, originalStatus: row.status ?? explicit ?? returns,
    ...http, errorIndicators, detailAvailability, api, latency };
}
export type TransactionEvent = ReturnType<typeof normalizeEvent>;
