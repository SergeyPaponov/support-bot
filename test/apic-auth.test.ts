import { test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { promises as fs } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ApicTokenManager, currentApicTokens, requestApicText, withApicCredentials } from '../src/apic-auth.js';
import { configuredSecrets, readConfig } from '../src/config.js';
import { type Fetch, UpstreamHttpError } from '../src/http.js';
import { Analyzer } from '../src/analyzer.js';
import { Providers } from '../src/providers.js';
import { createApp } from '../src/app.js';
import { createLogger } from '../src/logger.js';
import { getLogContext, runWithLogContext } from '../src/observability/context.js';
import { config, headers, httpInput, input } from './operational-fixtures.js';

const tokenResponse = (token = 'synthetic-access-1', expires_in: unknown = 28800) =>
  Response.json({ access_token: token, token_type: 'Bearer', ...(expires_in === undefined ? {} : { expires_in }) });
function deferred() { let resolve!: () => void; const promise = new Promise<void>(r => { resolve = r; }); return { promise, resolve }; }
function authFixture(options: { config?: Partial<typeof config>; handle?: (attempt: number, init?: RequestInit) => Promise<Response> } = {}) {
  let time = 0;
  const calls: { url: string; init?: RequestInit }[] = [];
  const cfg = { ...config, ...options.config };
  const fetcher: Fetch = async (url, init) => {
    calls.push({ url: String(url), init });
    assert.equal(String(url), cfg.APIC_TOKEN_URL);
    return options.handle ? options.handle(calls.length, init) : tokenResponse('synthetic-access-' + calls.length);
  };
  const tokens = new ApicTokenManager(cfg, fetcher, { now: () => time, wallNow: () => Date.parse('2026-11-25T00:00:00Z') + time });
  return { tokens, fetcher, cfg, calls, setTime: (ms: number) => { time = ms; } };
}
const authorization = (init?: RequestInit) => new Headers(init?.headers).get('authorization');

test('required dynamic auth configuration is validated; a static token never supplies a fallback', () => {
  const env = Object.fromEntries(Object.entries(config).map(([k, v]) => [k, String(v)]));
  for (const key of ['APIC_TOKEN_URL', 'APIC_TOKEN_USERNAME', 'APIC_TOKEN_PASSWORD', 'APIC_TOKEN_REALM', 'APIC_TOKEN_CLIENT_ID', 'APIC_TOKEN_CLIENT_SECRET']) {
    for (const value of [undefined, '', '   ']) assert.throws(() => readConfig({ ...env, APIC_TOKEN: 'obsolete-token', [key]: value }));
  }
  for (const patch of [{ APIC_TOKEN_URL: 'http://127.0.0.1/api/token' }, { APIC_TOKEN_URL: 'http://remote.example/api/token' },
    { APIC_TOKEN_URL: 'https://user:secret@apic.example/api/token' }, { APIC_TOKEN_URL: 'https://apic.example/api/token?password=secret' },
    { APIC_TOKEN_URL: 'https://apic.example/api/token#fragment' }, { APIC_TOKEN_URL: 'https://apic.example/{apiId}' },
    { APIC_TOKEN_TTL_SECONDS: '0' }, { APIC_TOKEN_TTL_SECONDS: '-1' }, { APIC_TOKEN_TTL_SECONDS: '1.5' },
    { APIC_TOKEN_TTL_SECONDS: 'Infinity' }, { APIC_TOKEN_EXPIRY_BUFFER_SECONDS: '-1' }, { APIC_TOKEN_EXPIRY_BUFFER_SECONDS: 'NaN' },
    { APIC_TOKEN_EXPIRY_BUFFER_SECONDS: '' }, { APIC_TOKEN_EXPIRY_BUFFER_SECONDS: '   ' }]) {
    assert.throws(() => readConfig({ ...env, ...patch }));
  }
  const parsed = readConfig({ ...env, APIC_TOKEN: 'obsolete-token', APIC_TOKEN_TTL_SECONDS: undefined, APIC_TOKEN_EXPIRY_BUFFER_SECONDS: undefined });
  assert.equal('APIC_TOKEN' in parsed, false); assert.equal(parsed.APIC_TOKEN_TTL_SECONDS, 28800); assert.equal(parsed.APIC_TOKEN_EXPIRY_BUFFER_SECONDS, 300);
});

test('construction is lazy; first cache miss posts the exact password grant with timeout and redirect protection', async () => {
  const f = authFixture(); assert.equal(f.calls.length, 0);
  assert.equal(await f.tokens.getAccessToken(), 'synthetic-access-1');
  const { init } = f.calls[0]!;
  assert.equal(init?.method, 'POST'); assert.equal(init.redirect, 'error'); assert.ok(init.signal instanceof AbortSignal);
  assert.equal(new Headers(init.headers).get('content-type'), 'application/json');
  assert.equal(new Headers(init.headers).get('accept-encoding'), '*'); assert.equal(authorization(init), null);
  assert.deepEqual(JSON.parse(String(init.body)), { username: config.APIC_TOKEN_USERNAME, password: config.APIC_TOKEN_PASSWORD,
    realm: config.APIC_TOKEN_REALM, client_id: config.APIC_TOKEN_CLIENT_ID, client_secret: config.APIC_TOKEN_CLIENT_SECRET, grant_type: 'password' });
  assert.equal(await f.tokens.getAccessToken(), 'synthetic-access-1'); assert.equal(f.calls.length, 1);
});

test('expires_in is primary; the default 300-second buffer refreshes exactly at its threshold', async () => {
  const f = authFixture({ config: { APIC_TOKEN_TTL_SECONDS: 10 }, handle: async n => tokenResponse('token-' + n, 1200) });
  await f.tokens.getAccessToken(); f.setTime(899999); assert.equal(await f.tokens.getAccessToken(), 'token-1');
  f.setTime(900000); assert.equal(await f.tokens.getAccessToken(), 'token-2'); assert.equal(f.calls.length, 2);
});

test('absent expires_in uses the 28800-second fallback, with a 300-second refresh buffer', async () => {
  const f = authFixture({ handle: async n => Response.json({ access_token: 'token-' + n, token_type: 'Bearer' }) });
  await f.tokens.getAccessToken(); f.setTime(28500000 - 1); assert.equal(await f.tokens.getAccessToken(), 'token-1');
  f.setTime(28500000); assert.equal(await f.tokens.getAccessToken(), 'token-2');
});

test('a configured fallback TTL and zero buffer are respected when expires_in is absent', async () => {
  const f = authFixture({ config: { APIC_TOKEN_TTL_SECONDS: 60, APIC_TOKEN_EXPIRY_BUFFER_SECONDS: 0 },
    handle: async n => Response.json({ access_token: 'token-' + n, token_type: 'bearer' }) });
  await f.tokens.getAccessToken(); f.setTime(59999); assert.equal(await f.tokens.getAccessToken(), 'token-1');
  f.setTime(60000); assert.equal(await f.tokens.getAccessToken(), 'token-2');
});

test('short-lived tokens cap the buffer at half their TTL without an authentication loop', async () => {
  const f = authFixture({ handle: async n => tokenResponse('token-' + n, 10) });
  assert.equal(await f.tokens.getAccessToken(), 'token-1'); f.setTime(4999); assert.equal(await f.tokens.getAccessToken(), 'token-1');
  f.setTime(5000); assert.equal(await f.tokens.getAccessToken(), 'token-2'); assert.equal(f.calls.length, 2);
});

test('expiration starts before authentication I/O, not at response receipt', async () => {
  const f = authFixture({ handle: async n => { if (n === 1) f.setTime(250000); return tokenResponse('token-' + n, 600); } });
  await f.tokens.getAccessToken(); f.setTime(299999); assert.equal(await f.tokens.getAccessToken(), 'token-1');
  f.setTime(300000); assert.equal(await f.tokens.getAccessToken(), 'token-2');
});

test('a token already expired on arrival fails once and leaves subsequent authentication possible', async () => {
  const f = authFixture({ handle: async n => { if (n === 1) f.setTime(1001); return tokenResponse('token-' + n, 1); } });
  await assert.rejects(() => f.tokens.getAccessToken(), { code: 'APIC_AUTHENTICATION_FAILED', status: 502 });
  assert.equal(f.calls.length, 1); assert.equal(await f.tokens.getAccessToken(), 'token-2');
});

for (const refresh of [false, true]) test(`single-flight deduplicates concurrent ${refresh ? 'refreshes' : 'cache misses'}`, async () => {
  const entered = deferred(), release = deferred();
  const f = authFixture({ handle: async n => {
    if (!refresh || n > 1) { entered.resolve(); await release.promise; }
    return tokenResponse('token-' + n, 600);
  } });
  if (refresh) { await f.tokens.getAccessToken(); f.setTime(300000); }
  const calls = Array.from({ length: 40 }, () => f.tokens.getAccessToken());
  await entered.promise; assert.equal(f.calls.length, refresh ? 2 : 1);
  release.resolve(); assert.deepEqual(await Promise.all(calls), Array(40).fill(refresh ? 'token-2' : 'token-1'));
  assert.equal(await f.tokens.getAccessToken(), refresh ? 'token-2' : 'token-1');
});

test('a failed single-flight rejects every waiter and clears the promise for recovery', async () => {
  const release = deferred();
  const f = authFixture({ handle: async n => {
    if (n === 1) { await release.promise; return Response.json({ error: 'private-auth-error' }, { status: 401 }); }
    return tokenResponse();
  } });
  const results = Promise.allSettled(Array.from({ length: 20 }, () => f.tokens.getAccessToken()));
  assert.equal(f.calls.length, 1); release.resolve();
  assert.ok((await results).every(r => r.status === 'rejected' && r.reason.code === 'APIC_AUTHENTICATION_FAILED'));
  assert.equal(await f.tokens.getAccessToken(), 'synthetic-access-1'); assert.equal(f.calls.length, 2);
});

test('failed refresh never falls back to the token that reached its refresh threshold', async () => {
  const f = authFixture({ handle: async n => n === 2 ? Response.json({}, { status: 503 }) : tokenResponse('token-' + n, 600) });
  assert.equal(await f.tokens.getAccessToken(), 'token-1'); f.setTime(300000);
  await assert.rejects(() => f.tokens.getAccessToken(), { code: 'APIC_AUTHENTICATION_FAILED' });
  assert.equal(await f.tokens.getAccessToken(), 'token-3'); assert.equal(f.calls.length, 3);
});

const valid = { access_token: 'valid-token', token_type: 'Bearer', expires_in: 28800 };
for (const [label, response] of [
  ['null', null], ['array', []], ['missing token', { token_type: 'Bearer' }], ['empty token', { ...valid, access_token: '' }],
  ['blank token', { ...valid, access_token: '   ' }], ['numeric token', { ...valid, access_token: 42 }],
  ['token CRLF', { ...valid, access_token: 'token\r\nAuthorization: bad' }], ['token whitespace', { ...valid, access_token: 'bad token' }],
  ['oversized token', { ...valid, access_token: 'x'.repeat(16385) }], ['missing type', { access_token: 'token' }],
  ['wrong type', { ...valid, token_type: 'Basic' }], ['zero expiry', { ...valid, expires_in: 0 }],
  ['negative expiry', { ...valid, expires_in: -1 }], ['fractional expiry', { ...valid, expires_in: 1.5 }],
  ['string expiry', { ...valid, expires_in: '28800' }], ['null expiry', { ...valid, expires_in: null }],
  ['unsafe expiry', { ...valid, expires_in: Number.MAX_VALUE }],
] as const) test(`invalid auth response is controlled and not cached: ${label}`, async () => {
  const f = authFixture({ handle: async n => n === 1 ? Response.json(response) : tokenResponse() });
  await assert.rejects(() => f.tokens.getAccessToken(), { code: 'APIC_AUTHENTICATION_FAILED', message: 'API Connect authentication failed' });
  assert.equal(await f.tokens.getAccessToken(), 'synthetic-access-1');
});

test('malformed JSON auth response fails safely', async () => {
  const f = authFixture({ handle: async () => new Response('private-invalid-json') });
  await assert.rejects(() => f.tokens.getAccessToken(), { code: 'APIC_AUTHENTICATION_FAILED' });
});

for (const status of [302, 401, 403, 404, 500]) test(`authentication HTTP ${status} is never itself retried`, async () => {
  const f = authFixture({ handle: async () => Response.json({ error: 'private-auth-body' }, { status }) });
  await assert.rejects(() => f.tokens.getAccessToken(), { code: 'APIC_AUTHENTICATION_FAILED', status: 502 });
  assert.equal(f.calls.length, 1);
});

for (const code of ['ETIMEDOUT', 'ECONNRESET', 'ENOTFOUND', 'ECONNREFUSED', 'CERT_HAS_EXPIRED', 'ERR_TLS_CERT_ALTNAME_INVALID', 'ABORT_ERR']) {
  test(`authentication ${code} fails safely and later recovers`, async () => {
    const f = authFixture({ handle: async n => {
      if (n === 1) throw Object.assign(new Error('private-transport-detail'), { code, cause: { password: config.APIC_TOKEN_PASSWORD } });
      return tokenResponse();
    } });
    await assert.rejects(() => f.tokens.getAccessToken(), { code: 'APIC_AUTHENTICATION_FAILED', status: 502 });
    assert.equal(await f.tokens.getAccessToken(), 'synthetic-access-1');
  });
}

test('the existing upstream deadline cancels a stalled authentication request', { timeout: 3000 }, async () => {
  const f = authFixture({ config: { UPSTREAM_TIMEOUT_MS: 100 }, handle: async (_n, init) => {
    await new Promise<void>((_resolve, reject) => init?.signal?.addEventListener('abort', () => reject(init.signal!.reason), { once: true }));
    return tokenResponse();
  } });
  // Keep a deterministic test-process handle alive; AbortSignal timeout is unref'ed.
  const timer = setTimeout(() => {}, 1000);
  try { await assert.rejects(() => f.tokens.getAccessToken(), { code: 'APIC_AUTHENTICATION_FAILED' }); assert.ok(f.calls[0]!.init!.signal!.aborted); }
  finally { clearTimeout(timer); }
});

test('conditional invalidation ignores unrelated and outdated tokens', async () => {
  const f = authFixture(); const old = await f.tokens.getAccessToken();
  f.tokens.invalidateToken('different-token'); assert.equal(await f.tokens.getAccessToken(), old);
  f.tokens.invalidateToken(old); const current = await f.tokens.getAccessToken(); assert.notEqual(old, current);
  f.tokens.invalidateToken(old); assert.equal(await f.tokens.getAccessToken(), current); assert.equal(f.calls.length, 2);
});

function resourceFixture(handle: (init: RequestInit, index: number) => Promise<Response>) {
  let authCalls = 0;
  const resourceCalls: { url: string; init: RequestInit }[] = [];
  const fetcher: Fetch = async (url, init = {}) => {
    if (String(url) === config.APIC_TOKEN_URL) { authCalls++; return tokenResponse('resource-token-' + authCalls); }
    resourceCalls.push({ url: String(url), init }); return handle(init, resourceCalls.length);
  };
  const tokens = new ApicTokenManager(config, fetcher);
  const request = (url = 'https://resource.example/path?limit=100') => requestApicText(tokens, fetcher, 'API Connect', url,
    { headers: { accept: 'application/json', 'x-custom': 'preserved' } }, config.UPSTREAM_TIMEOUT_MS);
  return { tokens, fetcher, resourceCalls, authCalls: () => authCalls, request };
}

test('401 refresh retries exactly the same resource URL, query and headers once with a new Bearer token', async () => {
  const f = resourceFixture(async (_init, index) => Response.json({ ok: true }, { status: index === 1 ? 401 : 200 }));
  assert.equal(await f.request(), '{"ok":true}'); assert.equal(f.authCalls(), 2);
  assert.equal(f.resourceCalls.length, 2); assert.equal(f.resourceCalls[0]!.url, f.resourceCalls[1]!.url);
  assert.deepEqual(f.resourceCalls.map(c => authorization(c.init)), ['Bearer resource-token-1', 'Bearer resource-token-2']);
  for (const { init } of f.resourceCalls) {
    assert.equal(new Headers(init.headers).get('accept'), 'application/json'); assert.equal(new Headers(init.headers).get('x-custom'), 'preserved');
    assert.equal(init.redirect, 'error');
  }
});

test('repeated 401 returns an upstream authentication error after only one resource retry', async () => {
  const f = resourceFixture(async () => Response.json({ error: 'unauthorized' }, { status: 401 }));
  await assert.rejects(() => f.request(), { code: 'APIC_AUTHENTICATION_FAILED', status: 502 });
  assert.equal(f.authCalls(), 2); assert.equal(f.resourceCalls.length, 2);
});

for (const status of [403, 404, 500, 503]) test(`resource HTTP ${status} does not invalidate or refresh`, async () => {
  const f = resourceFixture(async () => Response.json({}, { status }));
  await assert.rejects(() => f.request(), error => error instanceof UpstreamHttpError && error.upstreamStatus === status && error.code === 'UPSTREAM_HTTP_ERROR');
  assert.equal(f.authCalls(), 1); assert.equal(f.resourceCalls.length, 1); assert.equal(await f.tokens.getAccessToken(), 'resource-token-1');
});

test('a non-401 failure on the retry retains its original upstream error', async () => {
  const f = resourceFixture(async (_init, index) => Response.json({}, { status: index === 1 ? 401 : 503 }));
  await assert.rejects(() => f.request(), error => error instanceof UpstreamHttpError && error.upstreamStatus === 503);
  assert.equal(f.authCalls(), 2); assert.equal(f.resourceCalls.length, 2);
});

test('401 recovery preserves resource request method and payload without mutating its original headers', async () => {
  const f = resourceFixture(async (_init, index) => Response.json({}, { status: index === 1 ? 401 : 200 }));
  const originalHeaders = { 'content-type': 'application/json', accept: 'application/json' }, body = JSON.stringify({ query: 'unchanged' });
  await requestApicText(f.tokens, f.fetcher, 'test', 'https://resource.example', { method: 'POST', headers: originalHeaders, body }, 100);
  assert.deepEqual(originalHeaders, { 'content-type': 'application/json', accept: 'application/json' });
  assert.ok(f.resourceCalls.every(c => c.init.method === 'POST' && c.init.body === body));
});

test('resource transport failure does not refresh or retry authentication', async () => {
  const f = resourceFixture(async () => { throw Object.assign(new Error('private-network-detail'), { code: 'ECONNRESET' }); });
  await assert.rejects(() => f.request(), { code: 'UPSTREAM_UNAVAILABLE' });
  assert.equal(f.authCalls(), 1); assert.equal(f.resourceCalls.length, 1);
});

test('concurrent 401 responses share one authentication refresh', async () => {
  const allOld = deferred(), release = deferred(); let oldCalls = 0;
  const f = resourceFixture(async init => {
    if (authorization(init) === 'Bearer resource-token-1') {
      if (++oldCalls === 20) allOld.resolve(); await release.promise; return Response.json({}, { status: 401 });
    }
    return Response.json({ ok: true });
  });
  await f.tokens.getAccessToken();
  const requests = Array.from({ length: 20 }, () => f.request());
  await allOld.promise; release.resolve(); await Promise.all(requests);
  assert.equal(f.authCalls(), 2); assert.equal(f.resourceCalls.length, 40);
});

test('a delayed old-token 401 cannot invalidate the newer cached token', async () => {
  const slowEntered = deferred(), releaseSlow = deferred();
  const f = resourceFixture(async (init, index) => {
    if (index === 1) { slowEntered.resolve(); await releaseSlow.promise; return Response.json({}, { status: 401 }); }
    return Response.json({}, { status: authorization(init) === 'Bearer resource-token-1' ? 401 : 200 });
  });
  await f.tokens.getAccessToken(); const slow = f.request(); await slowEntered.promise;
  await f.request(); assert.equal(f.authCalls(), 2); releaseSlow.resolve(); await slow;
  assert.equal(f.authCalls(), 2); assert.equal(await f.tokens.getAccessToken(), 'resource-token-2');
});

test('Analytics and Management use the same lazily acquired token, including concurrent requests', async () => {
  let authCalls = 0; const tokensSeen: (string | null)[] = [];
  const fetcher: Fetch = async (url, init) => {
    if (String(url) === config.APIC_TOKEN_URL) { authCalls++; return tokenResponse('shared-token'); }
    tokensSeen.push(authorization(init));
    if (String(url).includes('/analytics/')) return Response.json({ total: 1, events: [{ global_transaction_id: input.transactionId, datetime: input.to }] });
    return Response.json({ openapi: '3.0.3', paths: {} });
  };
  const providers = new Providers(config, fetcher); assert.equal(authCalls, 0);
  await Promise.all([providers.apiConnectEvents(input), providers.spec('api:1.0')]);
  assert.equal(authCalls, 1); assert.deepEqual(tokensSeen, ['Bearer shared-token', 'Bearer shared-token']);
});

test('application startup and public probes do not acquire a token; APIC auth failure is HTTP 502 for the consumer', async () => {
  let calls = 0;
  const fetcher: Fetch = async () => { calls++; return Response.json({ error: 'invalid-password' }, { status: 401 }); };
  const logger = createLogger({ config: { LOG_DESTINATION: 'stdout' }, stdout: () => {} });
  const app = createApp(config, new Analyzer(config, fetcher), { logger }).listen(0, '127.0.0.1'); await once(app, 'listening');
  const address = app.address(); assert.ok(address && typeof address !== 'string');
  const base = `http://127.0.0.1:${address.port}`;
  try {
    assert.equal(calls, 0);
    for (const path of ['/healthz', '/readyz']) { const response = await fetch(base + path); assert.equal(response.status, 200); await response.text(); }
    assert.equal(calls, 0);
    const response = await fetch(base + '/api/analyze', { method: 'POST', headers, body: JSON.stringify(httpInput) });
    assert.equal(response.status, 502); assert.deepEqual(await response.json(), { error: { code: 'APIC_AUTHENTICATION_FAILED', message: 'API Connect authentication failed' } });
    assert.equal(calls, 1);
  } finally { await new Promise<void>(resolve => app.close(() => resolve())); await logger.close(); }
});

test('every token used by an analysis is protected from the diagnosis, independently of body logging', async () => {
  let authCalls = 0, documents = 0;
  const fetcher: Fetch = async url => {
    if (String(url) === config.APIC_TOKEN_URL) return tokenResponse('private-dynamic-token-' + ++authCalls);
    if (String(url).includes('/analytics/')) return Response.json({ total: 1, events: [{ global_transaction_id: httpInput.transaction_id,
      datetime: input.to, api_ref: 'example:1.0', org_name: config.APIC_ORG, catalog_name: config.APIC_CATALOG }] });
    if (String(url).includes('/spec/')) {
      if (++documents === 1) return Response.json({}, { status: 401 });
      return Response.json({ openapi: '3.0.3', info: { version: '1.0' }, paths: {} });
    }
    return Response.json({ choices: [{ message: { content: JSON.stringify({ summary: 'private-dynamic-token-1 private-dynamic-token-2',
      probableCause: 'Not established', confidence: 'low', evidence: [], nextSteps: [], missingInformation: [] }) } }] });
  };
  const analyzer = new Analyzer({ ...config, LOG_HTTP_BODY: 'none' }, fetcher, () => new Date(input.to));
  const result = await analyzer.analyzeTransaction(httpInput);
  assert.equal(authCalls, 2); assert.equal(documents, 2); assert.equal(result.apiId, 'example:1.0');
  assert.ok(!JSON.stringify(result).includes('private-dynamic-token-')); assert.deepEqual(currentApicTokens(), []);
});

test('request-local credential tracking does not mix tokens between concurrent analyses', async () => {
  const values = await Promise.all(['private-one', 'private-two'].map(token => withApicCredentials(async () => {
    await requestApicText({ async getAccessToken() { return token; }, invalidateToken() {} }, async () => Response.json({ ok: true }),
      'test', 'https://resource.example', {}, 100);
    await Promise.resolve(); return currentApicTokens();
  })()));
  assert.deepEqual(values, [['private-one'], ['private-two']]); assert.deepEqual(currentApicTokens(), []);
});

test('TRACE logging suppresses every raw auth body and protects credentials/tokens in stdout and files', async () => {
  const dir = await fs.mkdtemp(join(tmpdir(), 'support-apic-auth-logs-'));
  const out: string[] = [], errors: string[] = [];
  const logger = createLogger({ config: { LOG_DESTINATION: 'both', LOG_DIR: dir, LOG_LEVEL: 'trace', LOG_HTTP_BODY: 'all' },
    stdout: line => { out.push(line); }, stderr: line => { errors.push(line); } });
  let authCalls = 0, resourceCalls = 0;
  const tokens = new ApicTokenManager(config, async url => {
    assert.equal(String(url), config.APIC_TOKEN_URL); authCalls++;
    if (authCalls === 1) return Response.json({ marker: 'private-auth-error-marker', password: config.APIC_TOKEN_PASSWORD }, { status: 401 });
    return Response.json({ access_token: 'private-access-' + authCalls, token_type: 'Bearer', expires_in: 28800,
      marker: 'private-auth-success-marker', refresh_token: 'private-refresh-unused' });
  });
  const resource: Fetch = async (_url, init) => {
    resourceCalls++;
    return Response.json({ echo: 'private-access-2', nested: { authorization: authorization(init), client_secret: config.APIC_TOKEN_CLIENT_SECRET } },
      { status: resourceCalls === 1 ? 401 : 200 });
  };
  try {
    await runWithLogContext(logger, async () => {
      await assert.rejects(() => tokens.getAccessToken(), { code: 'APIC_AUTHENTICATION_FAILED' });
      await requestApicText(tokens, resource, 'API Connect', 'https://resource.example', {}, 100);
      await tokens.getAccessToken();
    });
    await logger.close();
    const file = await fs.readFile(join(dir, 'support-bot.log'), 'utf8'); assert.equal(file, out.join(''));
    const text = file + errors.join('');
    for (const secret of [...configuredSecrets(config), 'private-access-2', 'private-access-3', 'private-refresh-unused', 'private-auth-error-marker', 'private-auth-success-marker']) assert.ok(!text.includes(secret), 'Sensitive auth value reached logs');
    const records = out.map(line => JSON.parse(line));
    assert.equal(records.filter(r => r.event.startsWith('HTTP_RESPONSE_BODY') && r.upstreamService === 'API Connect authentication').length, 0);
    for (const event of ['APIC_TOKEN_CACHE_MISS', 'APIC_TOKEN_REQUEST_STARTED', 'APIC_TOKEN_REQUEST_FAILED', 'APIC_TOKEN_REQUEST_SUCCEEDED',
      'APIC_TOKEN_CACHE_HIT', 'APIC_TOKEN_INVALIDATED', 'APIC_AUTH_RETRY_STARTED']) assert.ok(records.some(r => r.event === event), event);
    assert.ok(records.every(r => /^[a-f0-9-]{36}$/.test(r.requestId)));
  } finally { await logger.close(); await fs.rm(dir, { recursive: true, force: true }); }
});

test('single-flight waiters retain independent correlation and masking contexts', async () => {
  const entered = deferred(), release = deferred(), out: string[] = [];
  const logger = createLogger({ config: { LOG_DESTINATION: 'stdout' }, stdout: line => { out.push(line); } });
  let authCalls = 0;
  const fetcher: Fetch = async url => {
    if (String(url) === config.APIC_TOKEN_URL) { authCalls++; entered.resolve(); await release.promise; return tokenResponse('private-shared-access'); }
    return Response.json({ echo: 'private-shared-access', ok: true });
  };
  const tokens = new ApicTokenManager(config, fetcher);
  const request = () => runWithLogContext(logger, async () => {
    const id = getLogContext()!.requestId;
    await requestApicText(tokens, fetcher, 'API Connect', 'https://resource.example', {}, 100);
    return id;
  });
  try {
    const a = request(); await entered.promise; const b = request(); release.resolve();
    const ids = await Promise.all([a, b]); await logger.flush();
    assert.notEqual(ids[0], ids[1]); assert.equal(authCalls, 1); assert.ok(!out.join('').includes('private-shared-access'));
    const records = out.map(line => JSON.parse(line));
    assert.ok(records.some(r => r.event === 'APIC_TOKEN_REFRESH_WAIT'));
    for (const id of ids) assert.equal(records.filter(r => r.requestId === id && r.event === 'HTTP_RESPONSE_BODY_IN' && r.upstreamService === 'API Connect').length, 1);
  } finally { release.resolve(); await logger.close(); }
});

test('all authentication lifecycle events carry safe metadata, including refresh, wait and failed retry', async () => {
  const release = deferred(), out: string[] = [];
  const logger = createLogger({ config: { LOG_DESTINATION: 'stdout' }, stdout: line => { out.push(line); } });
  const f = authFixture({ handle: async n => {
    if (n === 2) await release.promise;
    if (n === 4) return Response.json({}, { status: 503 });
    return tokenResponse('token-' + n, 600);
  } });
  try {
    await runWithLogContext(logger, async () => {
      await f.tokens.getAccessToken(); await f.tokens.getAccessToken(); f.setTime(300000);
      const a = f.tokens.getAccessToken(), b = f.tokens.getAccessToken(); release.resolve(); await Promise.all([a, b]);
      await assert.rejects(() => requestApicText(f.tokens, async () => Response.json({}, { status: 401 }),
        'test APIC', 'https://resource.example', {}, 100), { code: 'APIC_AUTHENTICATION_FAILED' });
      await assert.rejects(() => f.tokens.getAccessToken(), { code: 'APIC_AUTHENTICATION_FAILED' });
    });
    await logger.flush(); const records = out.map(line => JSON.parse(line));
    for (const event of ['APIC_TOKEN_CACHE_HIT', 'APIC_TOKEN_CACHE_MISS', 'APIC_TOKEN_REFRESH_REQUIRED', 'APIC_TOKEN_REQUEST_STARTED',
      'APIC_TOKEN_REQUEST_SUCCEEDED', 'APIC_TOKEN_REQUEST_FAILED', 'APIC_TOKEN_REFRESH_WAIT', 'APIC_TOKEN_INVALIDATED',
      'APIC_AUTH_RETRY_STARTED', 'APIC_AUTH_RETRY_FAILED']) assert.ok(records.some(r => r.event === event), event);
    const success = records.find(r => r.event === 'APIC_TOKEN_REQUEST_SUCCEEDED');
    assert.equal(success.expiresAt, '2026-11-25T00:10:00.000Z'); assert.equal(success.refreshAt, '2026-11-25T00:05:00.000Z');
    assert.equal(success.status, 200); assert.ok(success.durationMs >= 0);
    assert.equal(records.find(r => r.event === 'APIC_TOKEN_REQUEST_FAILED').status, 503);
    assert.equal(records.find(r => r.event === 'APIC_AUTH_RETRY_FAILED').status, 401);
    assert.deepEqual(records.filter(r => r.event === 'HTTP_REQUEST_OUT' && r.upstreamService === 'test APIC').map(r => r.retryAttempt), [0, 1]);
  } finally { release.resolve(); await logger.close(); }
});
