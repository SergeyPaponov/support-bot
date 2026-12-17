import { z } from 'zod';
import { ServiceError, transactionAnalysisInput } from './contracts.js';

export const splunkIndex = z.string().regex(/^[A-Za-z0-9_][A-Za-z0-9_-]{0,127}$/);
export const eventLimit = 200;
export type SplunkSearchMode = 'error-details' | 'full-details';

export function buildSplunkSearch(apic: string, ace: string, id: string, mode: SplunkSearchMode = 'error-details') {
  if (!splunkIndex.safeParse(apic).success || !splunkIndex.safeParse(ace).success ||
      !transactionAnalysisInput.shape.transaction_id.safeParse(id).success ||
      !['error-details', 'full-details'].includes(mode))
    throw new ServiceError('INVALID_INPUT', 'Invalid Splunk search parameters', 400);

  const errors = mode === 'error-details';
  return [
    `search (index=${apic} OR index=${ace}) "${id}"`,
    'spath',
    ...(errors ? [
      String.raw`rex field=_raw "\"status_code\"\s*:\s*\"(?<raw_status_code>[^\"]*)\""`,
      String.raw`rex field=_raw "\"returnCode\"\s*:\s*\"(?<raw_return_code>[^\"]*)\""`,
    ] : []),
    "eval exact_time = coalesce('commonData.timestamp', _time)",
    "eval caller = coalesce('commonData.caller', domain_name)",
    "eval service = coalesce('commonData.serviceName', 'custom_data.service_name', api_name)",
    "eval step = coalesce('commonData.event', uri_path)",
    ...(errors ? [
      'eval status = coalesce(returnCode, status_code, raw_return_code, raw_status_code)',
      `eval _raw = if(match(status, "^[45][0-9][0-9]") OR 'commonData.logLevel'="Error", _raw, null())`,
    ] : ['eval status = coalesce(returnCode, status_code)']),
    'sort 0 _time, exact_time',
    `head ${eventLimit + 1}`,
    'eventstats count AS wp2_count',
    'table _time, index, caller, service, step, status, _raw, wp2_count',
  ].join('\n| ');
}
