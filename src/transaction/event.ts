import { apiFields, type SplunkSearchMode } from '../splunk-search.js';
import type { SplunkRow } from '../splunk.js';
import type { Config } from '../config.js';
import { EvidenceStore, object } from './evidence.js';
import { httpStatus, normalizeField, single, utc, values, type Field } from './fields.js';

export type Mapping = Pick<Config, 'SPLUNK_INDEX_ACE' | 'SPLUNK_INDEX_APIC'>;
export type Warning = { eventId: string; code: string; field?: string };
type AceStep = 'ACE_HTTP_REQUEST' | 'ACE_REQUEST' | 'ACE_RESPONSE' | 'PROVIDER_REQUEST' | 'PROVIDER_RESPONSE';
const steps = new Map<string, AceStep>([
  ['HttpRequest', 'ACE_HTTP_REQUEST'], ['Request', 'ACE_REQUEST'], ['Response', 'ACE_RESPONSE'],
  ['ToProvider', 'PROVIDER_REQUEST'], ['FromProvider', 'PROVIDER_RESPONSE'],
  ['ToProviderPS10', 'PROVIDER_REQUEST'], ['FromProviderPS10', 'PROVIDER_RESPONSE'],
] as const);
type Indicator = 'HTTP_CLIENT_ERROR' | 'HTTP_SERVER_ERROR' | 'ACE_ERROR_LOG_LEVEL' | 'SPL_ERROR_FLAG' |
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
  // A provider-specific returnCode can look like an HTTP code. Keep it as evidence only.
  const returnOnly = returns !== undefined || (!explicit && row.raw_return_code != null);
  const status = normalizeField(explicit, returnOnly ? undefined : row.status,
    explicit === undefined && !returnOnly ? row.raw_status_code : undefined);
  const http = httpStatus(status);
  if (http.invalidStatus) warn('INVALID_STATUS');
  if (returnOnly && !explicit) warn('UNVERIFIED_RETURN_CODE');
  const logLevel = field('log_level', 'log_level', 'logLevel');
  const flag = normalizeField(row.is_error);
  if (Array.isArray(flag)) warn('AMBIGUOUS_FIELD', 'is_error');
  const errorIndicators: { eventId: string; type: Indicator; field: string }[] = [];
  function indicator(type: Indicator, field: string) { errorIndicators.push({ eventId: id, type, field }); }
  if (http.statusCandidates.length > 1) {
    warn('CONFLICTING_STATUS', 'status');
    indicator('CONFLICTING_STATUS', 'status');
  }
  if (http.statusCandidates.some(v => v >= 400 && v < 500)) indicator('HTTP_CLIENT_ERROR', 'status');
  if (http.statusCandidates.some(v => v >= 500)) indicator('HTTP_SERVER_ERROR', 'status');
  if (source === 'ACE' && values(logLevel).includes('Error')) indicator('ACE_ERROR_LOG_LEVEL', 'log_level');
  if (values(flag).includes('1')) indicator('SPL_ERROR_FLAG', 'is_error');
  if (field('error_code', 'errorCode')) indicator('EXPLICIT_ERROR_CODE', 'error_code');
  if (field('error_message', 'errorMessage')) indicator('EXPLICIT_ERROR_MESSAGE', 'error_message');
  const available = typeof row._raw === 'string' ? !!row._raw : row._raw?.some(Boolean);
  const detailAvailability: 'AVAILABLE' | 'MISSING' | 'OMITTED_BY_SEARCH_MODE' | 'UNKNOWN' = available ? 'AVAILABLE' : mode === 'full-details' || flag === '1' ? 'MISSING' :
    flag === '0' ? 'OMITTED_BY_SEARCH_MODE' : 'UNKNOWN';

  const api = source === 'APIC' ? Object.fromEntries(apiFields.map(k => [k, field(k)])) : undefined;
  const durations = ['latency_info', 'time_to_serve_request', 'processTime', 'duration_ms'] as const;
  const latency = durations.flatMap(key => {
    const v = field(key, key, key);
    if (!v && row[key] == null && !records.some(r => r[key] != null)) return [];
    const number = single(v);
    const known = key === 'duration_ms';
    return [{ eventId: id, field: key, unit: known ? 'ms' : undefined,
      durationMs: known && number && /^\d+(\.\d+)?$/.test(number) && Number(number) <= Number.MAX_SAFE_INTEGER ?
        Number(number) : undefined }];
  });
  return { id, originalPosition: position, source, originalStep, eventType, correlationStatus, globalTransactionId,
    aceTransactionId, timestamp, timestampSource, originalTimestamp: timestampSource === '_time' ? row._time : row.exact_time ?? exact,
    caller: field('caller', 'caller', 'caller'), service: field('service', 'service', 'serviceName'),
    provider: field('provider', 'providerSystem'), logLevel, originalStatus: row.status ?? explicit ?? returns,
    ...http, errorIndicators, detailAvailability, api, latency };
}
export type TransactionEvent = ReturnType<typeof normalizeEvent>;
