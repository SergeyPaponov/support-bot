import { AsyncLocalStorage } from 'node:async_hooks';
import { performance } from 'node:perf_hooks';
import { z } from 'zod';
import { configuredSecrets, type Config } from './config.js';
import { ServiceError } from './contracts.js';
import { parseJson, requestText, UpstreamHttpError, type Fetch } from './http.js';
import { safeErrorCode } from './logger.js';
import { getLogger, rememberSensitive } from './observability/context.js';
import { traceFunction } from './observability/tracing.js';
import { markPrivateHttpError } from './observability/errors.js';

export interface ApicTokenProvider {
  getAccessToken(): Promise<string>;
  invalidateToken(token: string): void;
}

// Track only credentials used by this analysis, independently of logging mode.
// The existing sanitizer receives them through its existing secrets argument.
const usedTokens = new AsyncLocalStorage<Set<string>>();
export const currentApicTokens = () => [...(usedTokens.getStore() ?? [])];
export function withApicCredentials<T extends (this: any, ...args: any[]) => any>(fn: T): T {
  return function(this: ThisParameterType<T>, ...args: Parameters<T>) {
    return usedTokens.run(new Set(), () => Reflect.apply(fn, this, args));
  } as T;
}
function rememberToken(token: string) { usedTokens.getStore()?.add(token); rememberSensitive(token); }
const authenticationError = (cause?: unknown) => new ServiceError('APIC_AUTHENTICATION_FAILED', 'API Connect authentication failed', 502, cause === undefined ? undefined : { cause });
const responseSchema = z.object({
  access_token: z.string().min(1).max(16384).regex(/^[A-Za-z0-9._~+\/-]+=*$/),
  token_type: z.string().regex(/^Bearer$/i),
  expires_in: z.number().int().min(1).max(2147483647).optional(),
});

/** One instance per production Analyzer, shared by Analytics and Management.
 * No startup I/O, persistence, refresh timers or static-token fallback.
 */
export class ApicTokenManager implements ApicTokenProvider {
  private cached?: { token: string; expiresAt: number; refreshAt: number };
  private inFlight?: Promise<string>;
  private now: () => number;
  private wallNow: () => number;
  constructor(private config: Config, private fetcher: Fetch = fetch, clocks: {
    now?: () => number; wallNow?: () => number;
  } = {}) {
    this.now = clocks.now ?? (() => performance.now());
    this.wallNow = clocks.wallNow ?? (() => Date.now());
    this.getAccessToken = traceFunction('apic-auth', 'getAccessToken', this.getAccessToken);
    this.invalidateToken = traceFunction('apic-auth', 'invalidateToken', this.invalidateToken);
    this.authenticate = traceFunction('apic-auth', 'authenticateApic', this.authenticate);
  }
  async getAccessToken(): Promise<string> {
    configuredSecrets(this.config).forEach(rememberSensitive);
    const now = this.now(), logger = getLogger();
    if (this.cached && now < this.cached.refreshAt) {
      rememberToken(this.cached.token);
      logger?.emit('debug', 'APIC_TOKEN_CACHE_HIT', { operation: 'getAccessToken' });
      return this.cached.token;
    }
    if (this.inFlight) {
      logger?.emit('debug', 'APIC_TOKEN_REFRESH_WAIT', { operation: 'getAccessToken' });
      const token = await this.inFlight; rememberToken(token); return token;
    }
    logger?.emit(this.cached ? 'info' : 'debug', this.cached ? 'APIC_TOKEN_REFRESH_REQUIRED' : 'APIC_TOKEN_CACHE_MISS', {
      operation: 'getAccessToken', refreshReason: !this.cached ? 'cache-empty' : now >= this.cached.expiresAt ? 'expired' : 'expiry-buffer',
    });
    const pending = this.authenticate(); this.inFlight = pending;
    try { const token = await pending; rememberToken(token); return token; }
    finally { if (this.inFlight === pending) this.inFlight = undefined; }
  }
  invalidateToken(token: string): void {
    if (this.cached?.token !== token) return;
    this.cached = undefined;
    getLogger()?.emit('warn', 'APIC_TOKEN_INVALIDATED', { operation: 'invalidateToken', refreshReason: 'http-401' });
  }
  private async authenticate(): Promise<string> {
    const started = this.now(), wallStarted = this.wallNow(), logger = getLogger();
    const metadata = { operation: 'authenticateApic' };
    let status: number | null = null, reason = 'upstream-failure';
    logger?.emit('info', 'APIC_TOKEN_REQUEST_STARTED', metadata);
    try {
      const text = await requestText(this.fetcher, 'API Connect authentication', this.config.APIC_TOKEN_URL, {
        method: 'POST', headers: { 'content-type': 'application/json', 'accept-encoding': '*' },
        body: JSON.stringify({ username: this.config.APIC_TOKEN_USERNAME, password: this.config.APIC_TOKEN_PASSWORD,
          realm: this.config.APIC_TOKEN_REALM, client_id: this.config.APIC_TOKEN_CLIENT_ID,
          client_secret: this.config.APIC_TOKEN_CLIENT_SECRET, grant_type: 'password' }),
      }, this.config.UPSTREAM_TIMEOUT_MS, { logResponseBody: false, onResponse: value => { status = value; } });
      reason = 'invalid-response';
      const parsed = responseSchema.safeParse(parseJson(text, 'API Connect authentication'));
      if (!parsed.success) throw authenticationError();
      const { access_token: token, expires_in } = parsed.data;
      const ttl = (expires_in ?? this.config.APIC_TOKEN_TTL_SECONDS) * 1000;
      const expiresAt = started + ttl;
      // A short-lived token gets at least half its lifetime before refresh.
      const buffer = Math.min(this.config.APIC_TOKEN_EXPIRY_BUFFER_SECONDS * 1000, ttl / 2);
      if (this.now() >= expiresAt) { reason = 'expired-on-arrival'; throw authenticationError(); }
      this.cached = { token, expiresAt, refreshAt: expiresAt - buffer };
      logger?.emit('info', 'APIC_TOKEN_REQUEST_SUCCEEDED', { ...metadata, status, durationMs: this.now() - started,
        expiresAt: new Date(wallStarted + ttl).toISOString(), refreshAt: new Date(wallStarted + ttl - buffer).toISOString() });
      return token;
    } catch (error) {
      markPrivateHttpError(error);
      logger?.emit('error', 'APIC_TOKEN_REQUEST_FAILED', { ...metadata, status, durationMs: this.now() - started,
        errorCode: 'APIC_AUTHENTICATION_FAILED', causeCode: safeErrorCode(error), refreshReason: reason, error, suppressErrorBodies: true });
      throw authenticationError(error);
    }
  }
}

/** Resource requests only: at most one 401-related retry, without recursion. */
export const requestApicText = traceFunction('apic-auth', 'requestApicText', async function(
  tokens: ApicTokenProvider, fetcher: Fetch, name: string, url: string, init: RequestInit, timeout: number, privateResponse = false,
): Promise<string> {
  const send = async (token: string, retryAttempt: number) => {
    rememberToken(token);
    const headers = Object.fromEntries(new Headers(init.headers));
    headers.authorization = `Bearer ${token}`;
    let partial = false;
    const text = await requestText(fetcher, name, url, { ...init, headers }, timeout, { retryAttempt,
      ...(privateResponse ? { logResponseBody:false, onResponse:(status:number)=>{ partial = status===206; }, sanitizeTransportError:(error:unknown) =>
        error instanceof UpstreamHttpError ? error : new ServiceError('UPSTREAM_UNAVAILABLE','Private upstream unavailable') } : {}) });
    if (partial) throw new ServiceError('UPSTREAM_INVALID_RESPONSE','Incomplete resource response');
    return text;
  };
  const token = await tokens.getAccessToken();
  try { return await send(token, 0); }
  catch (error) {
    if (!(error instanceof UpstreamHttpError) || error.upstreamStatus !== 401) throw error;
  }
  tokens.invalidateToken(token);
  const logger = getLogger(), started = performance.now(), metadata = { operation: name, retryAttempt: 1 };
  logger?.emit('warn', 'APIC_AUTH_RETRY_STARTED', { ...metadata, refreshReason: 'http-401' });
  let retryToken: string | undefined;
  try {
    retryToken = await tokens.getAccessToken();
    return await send(retryToken, 1);
  } catch (error) {
    const status = error instanceof UpstreamHttpError ? error.upstreamStatus : null;
    if (status === 401 && retryToken !== undefined) tokens.invalidateToken(retryToken);
    logger?.emit('error', 'APIC_AUTH_RETRY_FAILED', { ...metadata, status, durationMs: performance.now() - started,
      errorCode: status === 401 ? 'APIC_AUTHENTICATION_FAILED' : safeErrorCode(error) });
    if (status === 401) throw authenticationError(error);
    throw error;
  }
});
