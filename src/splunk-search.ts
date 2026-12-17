import { z } from 'zod';
import { ServiceError, transactionAnalysisInput } from './contracts.js';

export const splunkIndex = z.string().regex(/^[A-Za-z0-9_][A-Za-z0-9_-]{0,127}$/);
export const eventLimit = 200;
export type SplunkSearchMode = 'error-details' | 'full-details';

export const apiFields = ['api_ref', 'api_name', 'api_version', 'org_id', 'org_name', 'catalog_id',
  'catalog_name', 'request_method', 'http_method', 'uri_path', 'transaction_id'] as const;
export const projection = ['_time', 'index', 'caller', 'service', 'step', 'status', 'exact_time',
  'global_transaction_id', 'ace_transaction_id', 'log_level', 'error_code', 'error_message', 'provider',
  'is_error', 'status_code', 'returnCode', 'raw_status_code', 'raw_return_code', ...apiFields,
  'latency_info', 'time_to_serve_request', 'processTime', 'duration_ms'] as const;

export function buildSplunkSearch(apic: string, ace: string, id: string, mode: SplunkSearchMode = 'error-details') {
  if (!splunkIndex.safeParse(apic).success || !splunkIndex.safeParse(ace).success ||
      !transactionAnalysisInput.shape.transaction_id.safeParse(id).success ||
      !['error-details', 'full-details'].includes(mode))
    throw new ServiceError('INVALID_INPUT', 'Invalid Splunk search parameters', 400);

  const errors = mode === 'error-details';
  return [
    `search (index=${apic} OR index=${ace}) "${id}"`,
    'spath',
    String.raw`rex field=_raw "\"status_code\"\s*:\s*\"(?<raw_status_code>[^\"]*)\""`,
    String.raw`rex field=_raw "\"returnCode\"\s*:\s*\"(?<raw_return_code>[^\"]*)\""`,
    "eval exact_time = coalesce('commonData.timestamp', _time)",
    "eval caller = coalesce('commonData.caller', domain_name)",
    "eval service = coalesce('commonData.serviceName', 'custom_data.service_name', api_name)",
    "eval step = coalesce('commonData.event', uri_path)",
    "eval ace_transaction_id = 'commonData.transactionId'",
    "eval global_transaction_id = coalesce(mvdedup(mvappend('commonData.globalTransactionId', global_transaction_id)), 'commonData.globalTransactionId', global_transaction_id)",
    "eval log_level = 'commonData.logLevel'",
    'eval error_code = errorCode, error_message = errorMessage, provider = providerSystem',
    'eval status = coalesce(returnCode, status_code, raw_return_code, raw_status_code)',
    'eval is_error = if(isnotnull(mvfind(status, "^[45][0-9][0-9]")) OR isnotnull(mvfind(log_level, "^Error$")), 1, 0)',
    ...(errors ? ['eval _raw = if(is_error=1, _raw, null())'] : []),
    'sort 0 _time, exact_time',
    `head ${eventLimit + 1}`,
    'eventstats count AS wp2_count',
    `table ${projection.join(', ')}, _raw, wp2_count`,
  ].join('\n| ');
}
