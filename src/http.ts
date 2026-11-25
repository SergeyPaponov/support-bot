import { performance } from 'node:perf_hooks';
import { ServiceError } from './contracts.js';
import { safeErrorCode } from './logger.js';
import { getLogger } from './observability/context.js';
import { traceFunction } from './observability/tracing.js';

export type Fetch = typeof fetch;
export class UpstreamHttpError extends ServiceError {
  constructor(name: string, readonly upstreamStatus: number) { super('UPSTREAM_HTTP_ERROR', `${name} returned HTTP ${upstreamStatus}`); }
}
type ResponseOptions = {
  maxResponseBytes?: number; oversizedCode?: string; validateBody?: (text: string) => void;
  logResponseBody?: boolean; onResponse?: (status: number) => void; retryAttempt?: number;
};
export const requestText = traceFunction('http', 'requestText', async function(fetcher: Fetch, name: string, url: string,
  init: RequestInit, timeout: number, options: ResponseOptions = {}): Promise<string> {
  const logger = getLogger(), started = performance.now();
  const metadata = { method: init.method ?? 'GET', url, upstreamService: name,
    ...(options.retryAttempt === undefined ? {} : { retryAttempt: options.retryAttempt }) };
  let status: number | null = null;
  logger?.emit('info', 'HTTP_REQUEST_OUT', metadata);
  try {
    const response = await fetcher(url, { ...init, redirect: 'error', signal: AbortSignal.timeout(timeout) });
    status = response.status;
    options.onResponse?.(status);
    logger?.emit('info', 'HTTP_RESPONSE_IN', { ...metadata, status, durationMs: performance.now() - started });
    if (!response.ok) {
      // Inspect only a complete bounded error body. Inspection failures never replace
      // the original HTTP-status error with a transport error or expose raw prefixes.
      if (options.logResponseBody !== false && logger?.wantsBody(status)) {
        try {
          const reader = response.body?.getReader();
          const chunks: Uint8Array[] = []; let size = 0, exceeded = false;
          if (reader) {
            try {
              while (true) {
                const chunk = await reader.read(); if (chunk.done) break;
                size += chunk.value.byteLength;
                if (size > 1048576) { exceeded = true; break; }
                chunks.push(chunk.value);
              }
            } finally { await reader.cancel().catch(() => {}); }
          }
          if (exceeded) logger.emit('warn', 'HTTP_BODY_OMITTED', { ...metadata, status, reason: 'inspection-limit', loggedBytes: 0 });
          else logger.writeBody('HTTP_RESPONSE_BODY_IN', { ...metadata, status }, logger.prepareBody(Buffer.concat(chunks).toString('utf8'), true));
        } catch { logger.emit('warn', 'HTTP_BODY_OMITTED', { ...metadata, status, reason: 'unreadable-body' }); }
      } else await response.body?.cancel().catch(() => {});
      throw new UpstreamHttpError(name, response.status);
    }
    const reader = response.body?.getReader();
    if (!reader) throw new ServiceError('UPSTREAM_EMPTY', `${name} returned an empty response`);
    const chunks: Uint8Array[] = []; let size = 0;
    try {
      while (true) {
        const { done, value } = await reader.read(); if (done) break;
        size += value.byteLength;
        if (size > (options.maxResponseBytes ?? 1048576)) {
          throw new ServiceError(options.oversizedCode ?? 'UPSTREAM_TOO_LARGE', options.maxResponseBytes === undefined ?
            `${name} response exceeds 1 MiB` : `${name} response exceeds the configured byte limit`);
        }
        chunks.push(value);
      }
    } finally { await reader.cancel().catch(() => {}); }
    const text = Buffer.concat(chunks).toString('utf8');
    options.validateBody?.(text);
    if (options.logResponseBody !== false && logger?.wantsBody(status)) logger.writeBody('HTTP_RESPONSE_BODY_IN', { ...metadata, status }, logger.prepareBody(text, true));
    return text;
  } catch (error) {
    logger?.emit('error', 'HTTP_UPSTREAM_ERROR', { ...metadata, status, durationMs: performance.now() - started,
      errorCode: safeErrorCode(error), error });
    if (error instanceof ServiceError) throw error;
    throw new ServiceError('UPSTREAM_UNAVAILABLE', `${name} request failed or timed out`);
  }
});
export function parseJson(text: string, name: string): unknown {
  try { return JSON.parse(text); }
  catch { throw new ServiceError('UPSTREAM_INVALID_RESPONSE', `${name} returned invalid JSON`); }
}
