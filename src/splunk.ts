import { request as httpsRequest } from 'node:https';
import { Readable } from 'node:stream';
import { parseStructured } from './sanitization/structured-json.js';
import { z } from 'zod';
import { ConfigurationError, splunkTlsOptions, SplunkCaError, requireSplunk, type Config } from './config.js';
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
  latency_info: z.union([field, z.record(z.string(), z.unknown()), z.array(z.record(z.string(), z.unknown()))]),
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
  isDone: z.boolean().optional(), resultCount: z.union([z.number().int().nonnegative(), z.string().regex(/^\d+$/)]).optional(),
});
export class IncompleteSearchError extends ServiceError {
  constructor(readonly searchState: 'TRUNCATED' | 'INCOMPLETE') {
    super('SPLUNK_INCOMPLETE', 'Splunk results may be incomplete');
  }
}
const incomplete = () => new IncompleteSearchError('INCOMPLETE');
export type CountState = 'MATCHED' | 'MISSING' | 'PARTIAL' | 'EMPTY';
export type SplunkResults = SplunkRow[] & { readonly countState?: CountState };
const invalid = () => new ServiceError('SPLUNK_INVALID_RESPONSE', 'Invalid Splunk response structure');

export function parseSplunkResponse(text: string, limit = eventLimit.parse(undefined)): SplunkResults {
  if (!eventLimit.safeParse(limit).success) throw new ServiceError('SPLUNK_CONFIG', 'Invalid Splunk event limit', 500);
  let json: unknown;
  try { json = parseStructured(text, false, 64, 262144); }
  catch { throw new ServiceError('SPLUNK_INVALID_JSON', 'Invalid Splunk JSON'); }
  // Reject oversized arrays before the schema validator builds per-element issues.
  if (json && typeof json === 'object') {
    const { messages, results } = json as Record<string, unknown>;
    if (Array.isArray(messages) && messages.length > 1024) throw invalid();
    if (Array.isArray(results) && results.length > 1001)
      throw new ServiceError('LOG_LIMIT_EXCEEDED', `More than ${limit} Splunk events`, 422);
  }
  const parsed = envelope.safeParse(json);
  if (!parsed.success) throw invalid();
  const { messages, results, preview, init_offset, truncated, partial, isFinal, resultCount } = parsed.data;
  if (messages.some(m => !/^(info|debug|warn|warning)$/i.test(m.type)))
    throw new ServiceError('SPLUNK_SEARCH_ERROR', 'Splunk reported a search error');
  if (truncated || parsed.data.isTruncated) throw new IncompleteSearchError('TRUNCATED');
  if (parsed.data.isPartial || parsed.data.isDone === false ||
      preview || init_offset || partial || isFinal === false ||
      messages.some(m => /truncat|incomplete|partial|limit (?:was |has been )?reached|reached .*limit|exceed|auto.?finaliz|prematurely finaliz|timed? ?out|skipp|unavailable|not all|missing peer|maximum number/i.test(m.text)))
    throw incomplete();
  if (!results) throw invalid();
  if (results.length > limit)
    throw new ServiceError('LOG_LIMIT_EXCEEDED', `More than ${limit} Splunk events`, 422);
  if (resultCount !== undefined && Number(resultCount) !== results.length) throw incomplete();
  let counted = 0;
  const rows = results.map(value => {
    if (value && typeof value === 'object' && Object.values(value).some(v => Array.isArray(v) && v.length > 4096))
      throw invalid();
    const event = row.safeParse(value);
    if (!event.success) throw invalid();
    const { wp2_count, ...data } = event.data;
    if (wp2_count !== undefined && Number(wp2_count) !== results.length) throw incomplete();
    if (wp2_count !== undefined) counted++;
    return data;
  });
  // Preserve the array contract. Counts cover delivery after head, never upstream completeness.
  const countState: CountState = !rows.length ? 'EMPTY' : !counted ? 'MISSING' :
    counted === rows.length ? 'MATCHED' : 'PARTIAL';
  return Object.defineProperty(rows, 'countState', { value: countState });
}

// Only known transport codes may reach logs. Never forward exception messages.
const tlsReasons=new Map<string,string>([
  ['ERR_TLS_CERT_ALTNAME_INVALID','HOSTNAME_MISMATCH'],['CERT_HAS_EXPIRED','CERT_EXPIRED'],
  ['CERT_NOT_YET_VALID','CERT_NOT_YET_VALID'],
  ...['DEPTH_ZERO_SELF_SIGNED_CERT','SELF_SIGNED_CERT_IN_CHAIN','UNABLE_TO_VERIFY_LEAF_SIGNATURE',
    'UNABLE_TO_GET_ISSUER_CERT_LOCALLY','UNABLE_TO_GET_ISSUER_CERT','CERT_UNTRUSTED','CERT_REVOKED',
    'INVALID_CA','CERT_SIGNATURE_FAILURE'].map(code=>[code,'CERT_CHAIN'] as const),
  ...['ERR_SSL_WRONG_VERSION_NUMBER','ERR_SSL_SSLV3_ALERT_HANDSHAKE_FAILURE','ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION',
    'ERR_TLS_HANDSHAKE_TIMEOUT','EPROTO'].map(code=>[code,'TLS_HANDSHAKE'] as const),
  ...['ETIMEDOUT','UND_ERR_CONNECT_TIMEOUT','ABORT_ERR','UND_ERR_HEADERS_TIMEOUT','UND_ERR_BODY_TIMEOUT']
    .map(code=>[code,'TIMEOUT'] as const),
]);

// Replace arbitrary fetch/stream diagnostics before the shared HTTP logger sees them.
function transportError(error: unknown, bytes: number, diagnostic:{reason?:string;diagnosticCode?:string}): ServiceError {
  if (error instanceof UpstreamHttpError) {
    const status = error.upstreamStatus;
    const category = status === 401 ? 'UNAUTHORIZED' : status === 403 ? 'FORBIDDEN' :
      status === 429 ? 'RATE_LIMITED' : status >= 500 ? 'SERVER_ERROR' : 'HTTP_ERROR';
    return new ServiceError('SPLUNK_' + category, `Splunk returned HTTP ${status}`);
  }
  if (error instanceof ServiceError && error.code === 'UPSTREAM_TOO_LARGE')
    return new ServiceError(error.code, `Splunk response exceeds ${bytes} bytes`);
  if (error instanceof ServiceError && error.code === 'UPSTREAM_EMPTY') return invalid();
  const cause = error instanceof Error && error.cause ? error.cause : error;
  const raw=(cause as NodeJS.ErrnoException | null)?.code;
  const code=typeof raw==='string'?raw:'';
  diagnostic.reason=tlsReasons.get(code);
  if (diagnostic.reason) diagnostic.diagnosticCode=code;
  if ((error instanceof Error && /^(Timeout|Abort)Error$/.test(error.name)) || /TIMEOUT|ETIMEDOUT|ABORT_ERR/.test(code)) {
    diagnostic.reason='TIMEOUT';
    return new ServiceError('SPLUNK_TIMEOUT', 'Splunk request timed out');
  }
  if (diagnostic.reason || /TLS|SSL|CERT|SELF_SIGNED|UNABLE_TO_VERIFY/.test(code)) {
    diagnostic.reason ??= 'TLS_HANDSHAKE';
    return new ServiceError('SPLUNK_TLS', 'Splunk TLS failed');
  }
  return new ServiceError('SPLUNK_CONNECTION', 'Splunk connection failed');
}

const absolute = z.object({ from: z.string().datetime({ offset: true }), to: z.string().datetime({ offset: true }) })
  .refine(w => Date.parse(w.from) < Date.parse(w.to));

// Node fetch has no per-request CA option. Keep this HTTPS trust store
// private to the Splunk POST and stream through the existing bounded reader.
function splunkTransport(fetcher:Fetch,url:string,config:Config):Fetch {
  const {ca,rejectUnauthorized}=splunkTlsOptions(config);
  if (!ca && rejectUnauthorized) return fetcher;
  if (fetcher!==fetch || !url.startsWith('https:'))
    throw new ServiceError('SPLUNK_CONFIG','Splunk TLS options require native HTTPS transport',500);
  return async (_,init)=>new Promise<Response>((resolve,reject)=>{
    const req=httpsRequest(url,{method:'POST',headers:Object.fromEntries(new Headers(init?.headers)),
      agent:false,ca,rejectUnauthorized,signal:init?.signal ?? undefined},res=>{
      const status=res.statusCode!;
      if (status<200 || status>=300 || status===204 || status===205) {
        res.destroy();
        resolve(new Response(null,{status}));
      } else {
        resolve(new Response(Readable.toWeb(res) as ReadableStream<Uint8Array>,{status}));
      }
    });
    req.on('error',reject);
    req.end(String(init?.body));
  });
}

export async function searchSplunk(config: Config, input: SplunkInput, fetcher: Fetch = fetch) {
  const c = requireSplunk(config);
  const mode = input.mode ?? 'error-details';
  const search = buildSplunkSearch(c.SPLUNK_INDEX_APIC, c.SPLUNK_INDEX_ACE, input.transactionId, mode, c.SPLUNK_MAX_EVENTS);
  const window = absolute.optional().safeParse(input.window);
  if (!window.success) throw new ServiceError('INVALID_INPUT', 'Invalid Splunk time window', 400);
  const earliest_time = window.data ? String(Date.parse(window.data.from) / 1000) : c.SPLUNK_ET;
  const latest_time = window.data ? String(Date.parse(window.data.to) / 1000) : c.SPLUNK_LT;
  const url = new URL('/services/search/jobs', c.SPLUNK_HOSTNAME).href;
  const logger = getLogger(), start = performance.now();
  rememberSensitive(c.SPLUNK_TOKEN);
  const diagnostic:{reason?:string;diagnosticCode?:string}={};
  const metadata = { mode, earliest_time, latest_time, url };
  let status: number | null = null;
  logger?.emit('info', 'SPLUNK_SEARCH_STARTED', metadata);
  try {
    const text = await requestText(splunkTransport(fetcher,url,config), 'Splunk', url, {
      method: 'POST', headers: { authorization: `Bearer ${c.SPLUNK_TOKEN}`, 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ search, output_mode: 'json', exec_mode: 'oneshot', earliest_time, latest_time,
        max_count: String(c.SPLUNK_MAX_EVENTS + 1), count: String(c.SPLUNK_MAX_EVENTS + 1) }),
    }, config.UPSTREAM_TIMEOUT_MS, {
      logResponseBody: false, maxResponseBytes: c.SPLUNK_MAX_RESPONSE_BYTES,
      sanitizeTransportError: error => transportError(error, c.SPLUNK_MAX_RESPONSE_BYTES,diagnostic), onResponse: value => { status = value; },
    });
    if (status === 206) throw incomplete();
    const events = parseSplunkResponse(text, c.SPLUNK_MAX_EVENTS);
    logger?.emit('info', 'SPLUNK_SEARCH_COMPLETED', { ...metadata, status, eventCount: events.length, durationMs: performance.now() - start });
    return events;
  } catch (error) {
    if (error instanceof SplunkCaError) {
      diagnostic.reason=error.reason;
      diagnostic.diagnosticCode=error.diagnosticCode;
    }
    if (error instanceof ConfigurationError) error=new ServiceError('SPLUNK_CONFIG','Invalid Splunk TLS configuration',500);
    logger?.emit('error', 'SPLUNK_SEARCH_FAILED', { ...metadata, ...diagnostic, status, durationMs: performance.now() - start,
      errorCode: error instanceof ServiceError ? error.code : 'INTERNAL_ERROR' });
    throw error;
  }
}
