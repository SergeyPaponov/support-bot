import { z } from 'zod';
import { splunkSettings, type Config } from './config.js';
import { ServiceError, transactionSearchWindow } from './contracts.js';
import { requestText, UpstreamHttpError, type Fetch } from './http.js';
import { getLogger, rememberSensitive } from './observability/context.js';
import { buildSplunkSearch, eventLimit, projection, type SplunkSearchMode } from './splunk-search.js';

export type SplunkInput = {
  transactionId: string;
  mode?: SplunkSearchMode;
  window?: ReturnType<typeof transactionSearchWindow>;
};

const scalar = z.union([z.string(), z.number().finite()]);
const field = z.union([scalar, z.array(scalar)]).nullish();
const fields = Object.fromEntries(projection.map(key => [key, field])) as Record<typeof projection[number], typeof field>;
const row = z.object({
  ...fields,
  latency_info: z.union([field, z.record(z.unknown()), z.array(z.record(z.unknown()))]),
  index: z.union([z.string(), z.array(z.string())]),
  _raw: z.union([z.string(), z.array(z.string())]).nullish(),
  wp2_count: z.union([z.number().int(), z.string().regex(/^\d+$/)]).optional(),
});
export type SplunkRow = Omit<z.infer<typeof row>, 'wp2_count'>;
const envelope = z.object({
  results: z.array(z.unknown()).optional(),
  messages: z.array(z.object({ type: z.string(), text: z.string() })).default([]),
  preview: z.boolean().optional(), init_offset: z.number().optional(),
  truncated: z.boolean().optional(), isFinal: z.boolean().optional(),
  partial: z.boolean().optional(), isPartial: z.boolean().optional(), isTruncated: z.boolean().optional(),
  isDone: z.boolean().optional(), resultCount: z.union([z.number(), z.string()]).optional(),
});
const incomplete = () => new ServiceError('SPLUNK_INCOMPLETE', 'Splunk results may be incomplete');
const invalid = () => new ServiceError('SPLUNK_INVALID_RESPONSE', 'Invalid Splunk response structure');

export function parseSplunkResponse(text: string) {
  let json: unknown;
  try { json = JSON.parse(text); }
  catch { throw new ServiceError('SPLUNK_INVALID_JSON', 'Invalid Splunk JSON'); }
  const parsed = envelope.safeParse(json);
  if (!parsed.success) throw invalid();
  const { messages, results, preview, init_offset, truncated, partial, isFinal, resultCount } = parsed.data;
  if (messages.some(m => !/^(info|debug|warn|warning)$/i.test(m.type)))
    throw new ServiceError('SPLUNK_SEARCH_ERROR', 'Splunk reported a search error');
  if (parsed.data.isPartial || parsed.data.isTruncated || parsed.data.isDone === false ||
      preview || init_offset || truncated || partial || isFinal === false ||
      messages.some(m => /truncat|incomplete|partial|limit (?:was |has been )?reached|reached .*limit|exceed|auto.?finaliz|prematurely finaliz|timed? ?out|skipp|unavailable|not all|missing peer|maximum number/i.test(m.text)))
    throw incomplete();
  if (!results) throw invalid();
  if (results.length > eventLimit)
    throw new ServiceError('LOG_LIMIT_EXCEEDED', 'More than 200 Splunk events', 422);
  if (resultCount !== undefined && Number(resultCount) !== results.length) throw incomplete();
  return results.map(value => {
    const event = row.safeParse(value);
    if (!event.success) throw invalid();
    const { wp2_count, ...data } = event.data;
    if (wp2_count !== undefined && Number(wp2_count) !== results.length) throw incomplete();
    return data;
  });
}

// Replace arbitrary fetch/stream diagnostics before the shared HTTP logger sees them.
function transportError(error: unknown): ServiceError {
  if (error instanceof UpstreamHttpError) {
    const status = error.upstreamStatus;
    const category = status === 401 ? 'UNAUTHORIZED' : status === 403 ? 'FORBIDDEN' :
      status === 429 ? 'RATE_LIMITED' : status >= 500 ? 'SERVER_ERROR' : 'HTTP_ERROR';
    return new ServiceError('SPLUNK_' + category, `Splunk returned HTTP ${status}`);
  }
  if (error instanceof ServiceError && error.code === 'UPSTREAM_TOO_LARGE')
    return new ServiceError(error.code, 'Splunk response exceeds 1 MiB');
  if (error instanceof ServiceError && error.code === 'UPSTREAM_EMPTY') return invalid();
  const cause = error instanceof Error && error.cause ? error.cause : error;
  const code = (cause as NodeJS.ErrnoException | null)?.code ?? '';
  if ((error instanceof Error && /^(Timeout|Abort)Error$/.test(error.name)) || /TIMEOUT|ETIMEDOUT|ABORT_ERR/.test(code))
    return new ServiceError('SPLUNK_TIMEOUT', 'Splunk request timed out');
  if (/TLS|SSL|CERT|SELF_SIGNED|UNABLE_TO_VERIFY/.test(code))
    return new ServiceError('SPLUNK_TLS', 'Splunk TLS failed');
  return new ServiceError('SPLUNK_CONNECTION', 'Splunk connection failed');
}

const absolute = z.object({ from: z.string().datetime({ offset: true }), to: z.string().datetime({ offset: true }) })
  .refine(w => Date.parse(w.from) < Date.parse(w.to));

export async function searchSplunk(config: Config, input: SplunkInput, fetcher: Fetch = fetch) {
  const settings = splunkSettings.safeParse(config);
  if (!settings.success) throw new ServiceError('SPLUNK_CONFIG', 'Missing or invalid Splunk configuration', 500);
  const c = settings.data;
  const mode = input.mode ?? 'error-details';
  const search = buildSplunkSearch(c.SPLUNK_INDEX_APIC, c.SPLUNK_INDEX_ACE, input.transactionId, mode);
  const window = absolute.optional().safeParse(input.window);
  if (!window.success) throw new ServiceError('INVALID_INPUT', 'Invalid Splunk time window', 400);
  const earliest_time = window.data ? String(Date.parse(window.data.from) / 1000) : c.SPLUNK_ET;
  const latest_time = window.data ? String(Date.parse(window.data.to) / 1000) : c.SPLUNK_LT;
  const url = new URL('/services/search/jobs', c.SPLUNK_HOSTNAME).href;
  const logger = getLogger(), start = performance.now();
  rememberSensitive(c.SPLUNK_TOKEN);
  const metadata = { mode, earliest_time, latest_time, url };
  let status: number | null = null;
  logger?.emit('info', 'SPLUNK_SEARCH_STARTED', metadata);
  try {
    const text = await requestText(fetcher, 'Splunk', url, {
      method: 'POST', headers: { authorization: `Bearer ${c.SPLUNK_TOKEN}`, 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ search, output_mode: 'json', exec_mode: 'oneshot', earliest_time, latest_time,
        max_count: String(eventLimit + 1), count: String(eventLimit + 1) }),
    }, config.UPSTREAM_TIMEOUT_MS, {
      logResponseBody: false, sanitizeTransportError: transportError, onResponse: value => { status = value; },
    });
    if (status === 206) throw incomplete();
    const events = parseSplunkResponse(text);
    logger?.emit('info', 'SPLUNK_SEARCH_COMPLETED', { ...metadata, status, eventCount: events.length, durationMs: performance.now() - start });
    return events;
  } catch (error) {
    logger?.emit('error', 'SPLUNK_SEARCH_FAILED', { ...metadata, status, durationMs: performance.now() - start,
      errorCode: error instanceof ServiceError ? error.code : 'INTERNAL_ERROR' });
    throw error;
  }
}
