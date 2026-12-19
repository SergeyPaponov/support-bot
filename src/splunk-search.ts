import { z } from 'zod';
import { ServiceError, transactionAnalysisInput } from './contracts.js';

export const splunkIndex = z.string().regex(/^[A-Za-z0-9_][A-Za-z0-9_-]{0,127}$/);
export const eventLimit = z.number().int().min(1).max(1000).default(200);
export const byteLimit = z.number().int().min(1024).max(10485760).default(5242880);
export type SplunkSearchMode = 'error-details' | 'full-details';

export const apiFields = ['api_ref', 'api_name', 'api_version', 'org_id', 'org_name', 'catalog_id',
  'catalog_name', 'request_method', 'http_method', 'uri_path', 'transaction_id'] as const;
export const projection = ['_time', 'index', '_cd', '_bkt', 'splunk_server', 'caller', 'service', 'step', 'status', 'original_status', 'exact_time',
  'global_transaction_id', 'x-global-transaction-id', 'common-transaction-id', 'common_transaction_id', 'ace_transaction_id', 'log_level', 'error_code', 'error_message', 'provider',
  'is_error', 'status_code', 'returnCode', 'raw_status_code', 'raw_return_code', ...apiFields,
  'latency_info', 'time_to_serve_request', 'processTime', 'duration_ms'] as const;

export function buildSplunkSearch(apic: string, ace: string, id: string, mode: SplunkSearchMode = 'error-details', limit = eventLimit.parse(undefined)) {
  if (!eventLimit.safeParse(limit).success || !splunkIndex.safeParse(apic).success || !splunkIndex.safeParse(ace).success ||
      !transactionAnalysisInput.shape.transaction_id.safeParse(id).success ||
      !['error-details', 'full-details'].includes(mode))
    throw new ServiceError('INVALID_INPUT', 'Invalid Splunk search parameters', 400);

  const errors = mode === 'error-details';
  const signals = [
    'isnotnull(mvfind(is_error, "^1$"))',
    ...['original_status', 'status_code', 'raw_status_code', 'returnCode', 'raw_return_code'].map(key =>
      `isnotnull(mvfind(${key}, "^[[:space:]]*[45][0-9][0-9]"))`),
    'isnotnull(mvfind(log_level, "^Error$"))',
    'isnotnull(mvfind(error_code, "[^[:space:]]"))',
    'isnotnull(mvfind(error_message, "[^[:space:]]"))',
  ];
  return [
    `search (index=${apic} OR index=${ace}) "${id}"`,
    'spath',
    String.raw`rex field=_raw max_match=0 "\"status_code\"\s*:\s*\"(?<raw_status_code>[^\"]*)\""`,
    String.raw`rex field=_raw max_match=0 "\"returnCode\"\s*:\s*\"(?<raw_return_code>[^\"]*)\""`,
    "eval exact_time = coalesce('commonData.timestamp', _time)",
    "eval caller = coalesce('commonData.caller', domain_name)",
    "eval service = coalesce('commonData.serviceName', 'custom_data.service_name', api_name)",
    "eval step = coalesce('commonData.event', uri_path)",
    ...[
      ['ace_transaction_id', "'commonData.transactionId'"],
      ['global_transaction_id', "'commonData.globalTransactionId'", "'x-global-transaction-id'",
        "'request_http_headers{}.x-global-transaction-id'", "'request_http_headers.x-global-transaction-id'"],
      ['common_transaction_id', "'common-transaction-id'", "'commonData.commonTransactionId'",
        "'request_http_headers{}.common-transaction-id'", "'request_http_headers.common-transaction-id'"],
      ['log_level', "'commonData.logLevel'"], ['error_code','errorCode'], ['error_message','errorMessage'],
    ].map(fields=>`eval ${fields[0]} = coalesce(mvdedup(mvappend(${fields.join(', ')})), ${fields.join(', ')})`),
    'eval provider = coalesce(provider, providerSystem)',
    'eval original_status = status',
    'eval status = coalesce(original_status, mvdedup(mvappend(status_code, raw_status_code, returnCode, raw_return_code)))',
    `eval is_error = if(${signals.join(' OR ')}, 1, 0)`,
    ...(errors ? ['eval _raw = if(is_error=1, _raw, null())'] : []),
    'sort 0 _time, exact_time',
    `head ${limit + 1}`,
    'eventstats count AS wp2_count',
    `table ${projection.join(', ')}, _raw, wp2_count`,
  ].join('\n| ');
}
