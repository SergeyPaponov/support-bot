import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter, once } from 'node:events';
import { createServer, request } from 'node:http';
import { connect } from 'node:net';
import { promises as fs } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createApp } from '../src/app.js';
import { Analyzer } from '../src/analyzer.js';
import { requestText, type Fetch } from '../src/http.js';
import { createLogger } from '../src/logger.js';
import { runWithLogContext } from '../src/observability/context.js';
import { Lifecycle } from '../src/lifecycle.js';
import { logHttpParserErrors } from '../src/observability/http.js';
import { installShutdown } from '../src/shutdown.js';
import { config, headers, httpInput, mockAnalyzer } from './operational-fixtures.js';
import { mockApicAuthentication } from './apic-fixtures.js';

function capture(options: Parameters<typeof createLogger>[0] = {}) {
  const lines: string[] = [], errors: string[] = [];
  const logger = createLogger({ ...options, config: { LOG_DESTINATION: 'stdout', ...options.config },
    stdout: line => { lines.push(line); }, stderr: line => { errors.push(line); } });
  return { logger, lines, errors, records: () => lines.map(line => JSON.parse(line)) };
}
async function serve(logger: ReturnType<typeof createLogger>, analyzer: Pick<Analyzer, 'analyzeTransaction'> = mockAnalyzer().analyzer, lifecycle?: Lifecycle) {
  const server = createApp(config, analyzer, { logger, lifecycle }).listen(0, '127.0.0.1'); await once(server, 'listening');
  const address = server.address(); assert.ok(address && typeof address !== 'string');
  return { base: `http://127.0.0.1:${address.port}`, async close() { await new Promise<void>(resolve => server.close(() => resolve())); } };
}
function deferred() { let resolve!: () => void; const promise = new Promise<void>(r => { resolve = r; }); return { promise, resolve }; }

test('native HTTP parser rejects malformed requests and oversized headers without logging raw packets', async () => {
  const f = capture(), server = createServer(createApp(config, mockAnalyzer().analyzer, { logger: f.logger }));
  logHttpParserErrors(server, f.logger);
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  const address = server.address(); assert.ok(address && typeof address !== 'string');
  try {
    for (const [packet, status] of [
      ['INVALID METHOD /private-parser-path HTTP/1.1\r\nAuthorization: private-parser-secret\r\n\r\n', 400],
      ['GET /healthz HTTP/1.1\r\nHost: localhost\r\nCookie: private-parser-secret' + 'x'.repeat(32768) + '\r\n\r\n', 431],
    ] as const) {
      const socket = connect(address.port, '127.0.0.1'); let response = '';
      socket.setEncoding('utf8'); socket.on('data', data => { response += data; });
      socket.end(packet); await once(socket, 'close');
      assert.ok(response.startsWith(`HTTP/1.1 ${status}`));
    }
    await f.logger.flush();
    assert.deepEqual(f.records().filter(r => r.event === 'HTTP_REQUEST_ERROR').map(r => r.status), [400, 431]);
    assert.equal(new Set(f.records().filter(r => r.event === 'HTTP_REQUEST_IN').map(r => r.requestId)).size, 2);
    assert.ok(!f.lines.join('').includes('private-parser'));
  } finally { await new Promise<void>(resolve => server.close(() => resolve())); await f.logger.close(); }
});

test('every incoming request is correlated, including probes, invalid JSON, authentication, Origin and unknown methods/routes', async () => {
  const f = capture(), app = await serve(f.logger);
  try {
    const cases = [
      { path: '/healthz', method: 'GET', status: 200, headers: {} },
      { path: '/readyz', method: 'GET', status: 200, headers: {} },
      { path: '/api/analyze', method: 'POST', status: 401, headers: {}, body: 'private incoming body' },
      { path: '/api/analyze', method: 'POST', status: 403, headers: { ...headers, origin: 'https://blocked.example' }, body: '{}' },
      { path: '/api/analyze', method: 'POST', status: 400, headers, body: '{"password":"private-json-secret"' },
      { path: '/api/analyze', method: 'PUT', status: 404, headers },
      { path: '/unknown-private-identifier?access_token=private-query-value', method: 'GET', status: 404, headers },
    ];
    const ids: string[] = [];
    for (const c of cases) {
      const response = await fetch(app.base + c.path, { method: c.method, headers: { ...c.headers, 'x-request-id': 'untrusted-external-id' }, body: c.body });
      assert.equal(response.status, c.status); ids.push(response.headers.get('x-request-id')!); await response.text();
    }
    await f.logger.flush();
    assert.equal(new Set(ids).size, cases.length);
    for (const [index, id] of ids.entries()) {
      assert.match(id, /^[0-9a-f-]{36}$/); assert.notEqual(id, 'untrusted-external-id');
      const records = f.records().filter(r => r.requestId === id);
      assert.ok(records.some(r => r.event === 'HTTP_REQUEST_IN'));
      assert.equal(records.find(r => r.event === 'HTTP_RESPONSE_OUT')?.status, cases[index]!.status);
      if (cases[index]!.status >= 400) assert.ok(records.some(r => r.event === 'HTTP_REQUEST_ERROR'));
    }
    const text = f.lines.join('');
    for (const raw of ['private incoming body', 'private-json-secret', 'private-query-value']) assert.ok(!text.includes(raw));
    assert.ok(text.includes('/unknown-private-identifier'));
    assert.ok(f.records().some(r => r.event === 'HTTP_RESPONSE_BODY_OUT' && r.status === 400));
  } finally { await app.close(); await f.logger.close(); }
});

test('upstream HTTP status errors retain their status/body, while transport failures use status null with safe codes', async () => {
  const f = capture();
  try {
    await runWithLogContext(f.logger, async () => {
      const success: Fetch = async () => Response.json({ status: 'ok', access_token: 'private-success-token' });
      assert.equal(JSON.parse(await requestText(success, 'test upstream', 'https://example.com/path?api_key=private-query-token', {}, 100)).status, 'ok');
      for (const status of [400, 503]) {
        const fetcher: Fetch = async () => Response.json({ message: 'Upstream rejected the request', password: 'private-error-token' }, { status });
        await assert.rejects(() => requestText(fetcher, 'test upstream', 'https://example.com', {}, 100), { code: 'UPSTREAM_HTTP_ERROR' });
      }
      for (const code of ['ETIMEDOUT', 'ECONNREFUSED', 'ECONNRESET', 'ENOTFOUND', 'CERT_HAS_EXPIRED', 'ERR_TLS_CERT_ALTNAME_INVALID', 'ABORT_ERR']) {
        const fetcher: Fetch = async () => { throw Object.assign(new Error('private-transport-error'), { code }); };
        await assert.rejects(() => requestText(fetcher, 'test upstream', 'https://example.com', {}, 100), { code: 'UPSTREAM_UNAVAILABLE' });
      }
    });
    await f.logger.flush();
    const records = f.records(), responses = records.filter(r => r.event === 'HTTP_RESPONSE_IN');
    assert.deepEqual(responses.map(r => r.status), [200, 400, 503]);
    assert.equal(records.filter(r => r.event === 'HTTP_RESPONSE_BODY_IN').length, 3);
    const transport = records.filter(r => r.event === 'HTTP_UPSTREAM_ERROR' && r.status === null);
    assert.deepEqual(transport.map(r => r.errorCode), ['ETIMEDOUT', 'ECONNREFUSED', 'ECONNRESET', 'ENOTFOUND', 'CERT_HAS_EXPIRED', 'ERR_TLS_CERT_ALTNAME_INVALID', 'ABORT_ERR']);
    for (const raw of ['private-success-token', 'private-error-token', 'private-query-token']) assert.ok(!f.lines.join('').includes(raw));
    assert.ok(transport.every(r => r.errorMessage === 'private-transport-error'));
  } finally { await f.logger.close(); }
});

for (const mode of ['all', 'errors', 'none'] as const) test(`body logging mode ${mode} is independent of application response content`, async () => {
  const f = capture({ config: { LOG_HTTP_BODY: mode } });
  try {
    await runWithLogContext(f.logger, async () => {
      assert.equal(await requestText(async () => Response.json({ n: 1 }), 'test', 'https://example.com', {}, 100), '{"n":1}');
      await assert.rejects(() => requestText(async () => Response.json({ n: 2 }, { status: 500 }), 'test', 'https://example.com', {}, 100));
    });
    await f.logger.flush();
    const bodies = f.records().filter(r => r.event === 'HTTP_RESPONSE_BODY_IN');
    assert.equal(bodies.length, mode === 'all' ? 2 : mode === 'errors' ? 1 : 0);
    assert.equal(f.records().filter(r => r.event === 'HTTP_RESPONSE_IN').length, 2);
  } finally { await f.logger.close(); }
});

test('response inspection never consumes a body twice, mutates application data or bypasses response limits', async () => {
  const f = capture(); let cancelled = false;
  try {
    await runWithLogContext(f.logger, async () => {
      const text = '{"status":"ok","password":"private-body-secret"}';
      const value = await requestText(async () => new Response(text), 'test', 'https://example.com', {}, 100);
      assert.equal(value, text);
      const response = new Response(new ReadableStream({ pull(controller) { controller.enqueue(new Uint8Array(1048577)); }, cancel() { cancelled = true; } }));
      await assert.rejects(() => requestText(async () => response, 'test', 'https://example.com', {}, 100), { code: 'UPSTREAM_TOO_LARGE' });
      const binary = await requestText(async () => new Response('uninspectable-private-html'), 'test', 'https://example.com', {}, 100);
      assert.equal(binary, 'uninspectable-private-html');
    });
    await f.logger.flush();
    assert.equal(cancelled, true);
    assert.ok(!f.lines.join('').includes('private-body-secret'));
    assert.ok(f.lines.join('').includes('uninspectable-private-html'));
    const binary = f.logger.prepareBody(Buffer.from([0, 1, 2]), true, 'application/octet-stream');
    f.logger.writeBody('HTTP_RESPONSE_BODY_IN', { status: 200 }, binary); await f.logger.flush();
    assert.ok(f.records().some(r => r.event === 'HTTP_BODY_OMITTED'));
  } finally { await f.logger.close(); }
});

test('unreadable and oversized error bodies preserve the original upstream HTTP failure', async () => {
  const f = capture(); let cancelled = false;
  try {
    await runWithLogContext(f.logger, async () => {
      const unreadable: Fetch = async () => new Response(new ReadableStream({
        start(controller) { controller.error(new Error('private-unreadable-body')); },
      }), { status: 403 });
      const oversized: Fetch = async () => new Response(new ReadableStream({
        pull(controller) { controller.enqueue(new Uint8Array(1048577)); }, cancel() { cancelled = true; },
      }), { status: 503 });
      for (const fetcher of [unreadable, oversized]) {
        await assert.rejects(() => requestText(fetcher, 'test', 'https://example.com', {}, 100), { code: 'UPSTREAM_HTTP_ERROR' });
      }
    });
    await f.logger.flush();
    assert.equal(cancelled, true);
    assert.deepEqual(f.records().filter(r => r.event === 'HTTP_UPSTREAM_ERROR').map(r => r.status), [403, 503]);
    assert.ok(f.records().some(r => r.event === 'HTTP_BODY_OMITTED' && r.reason === 'inspection-limit'));
    assert.ok(!f.lines.join('').includes('private-unreadable-body'));
  } finally { await f.logger.close(); }
});

test('parallel HTTP analyses have isolated generated IDs, shared per-request transaction correlation and nested spans', async () => {
  const f = capture(); const bothLlm = deferred(), release = deferred(); let arrivals = 0;
  const fetcher: Fetch = async (url, init) => {
    const u = new URL(String(url));
    if (u.pathname.startsWith('/analytics/')) return Response.json({ total: 1, events: [{ id: 'event', event: {
      global_transaction_id: u.searchParams.get('global_transaction_id')!.slice('equals:'.length), datetime: u.searchParams.get('end'),
      api_ref: 'sample:1.0', org_name: config.APIC_ORG, catalog_name: config.APIC_CATALOG,
    } }] });
    if (u.pathname.startsWith('/spec/')) return Response.json({ openapi: '3.0.3', info: { version: '1.0', 'x-ibm-name': 'sample' }, paths: {} });
    assert.equal(u.pathname, '/llm'); arrivals++; if (arrivals === 2) bothLlm.resolve(); await release.promise;
    return Response.json({ choices: [{ message: { content: JSON.stringify({ summary: 'No evidence', probableCause: 'Insufficient information', confidence: 'low', evidence: [], nextSteps: [], missingInformation: [] }) } }] });
  };
  const app = await serve(f.logger, new Analyzer(config, mockApicAuthentication(fetcher)));
  try {
    const requests = ['private-txn-one', 'private-txn-two'].map(transaction_id => fetch(app.base + '/api/analyze', { method: 'POST', headers,
      body: JSON.stringify({ transaction_id }) }));
    await bothLlm.promise; release.resolve();
    const responses = await Promise.all(requests), ids = responses.map(r => r.headers.get('x-request-id'));
    assert.notEqual(ids[0], ids[1]);
    const bodies = await Promise.all(responses.map(r => r.json()));
    assert.deepEqual(bodies.map(b => b.transactionId), ['private-txn-one', 'private-txn-two']);
    await f.logger.flush();
    for (const id of ids) {
      const records = f.records().filter(r => r.requestId === id);
      assert.equal(records.filter(r => r.event === 'HTTP_REQUEST_OUT' && r.upstreamService !== 'API Connect authentication').length, 3);
      const refs = new Set(records.map(r => r.transactionRef).filter(Boolean)); assert.equal(refs.size, 1);
      const spans = new Set(records.map(r => r.spanId).filter(Boolean));
      assert.ok(records.filter(r => r.parentSpanId).every(r => spans.has(r.parentSpanId)));
      assert.ok(records.filter(r => r.transactionId).every(r => r.transactionId === '***MASKED***'));
      assert.ok(records.some(r => r.event === 'FUNCTION_ENTER' && r.functionName === 'resolveTransactionApi'));
      assert.ok(records.some(r => r.event === 'FUNCTION_ENTER' && r.functionName === 'buildDiagnosticContext'));
    }
    assert.ok(!f.lines.join('').includes('private-txn-one') && !f.lines.join('').includes('private-txn-two'));
  } finally { release.resolve(); await app.close(); await f.logger.close(); }
});

test('client disconnects emit HTTP_REQUEST_ABORTED without misreporting HTTP 200', async () => {
  const entered = deferred(), release = deferred(), aborted = deferred();
  const lines: string[] = [];
  const logger = createLogger({ config: { LOG_DESTINATION: 'stdout' }, stdout: line => {
    lines.push(line); if (JSON.parse(line).event === 'HTTP_REQUEST_ABORTED') aborted.resolve();
  } });
  const lifecycle = new Lifecycle(); lifecycle.markReady();
  const analyzer = { async analyzeTransaction(input: { transaction_id: string }) {
    entered.resolve(); await release.promise;
    return { transactionId: input.transaction_id, apiId: 'sample:1.0', diagnosis: { summary: 'ok', probableCause: 'ok', confidence: 'low' as const, evidence: [], nextSteps: [], missingInformation: [] }, sources: { splunk: 0, apiConnect: 1, specification: 'API Connect' }, warnings: [] };
  } };
  const app = await serve(logger, analyzer, lifecycle);
  try {
    const req = request(app.base + '/api/analyze', { method: 'POST', headers }); req.on('error', () => {});
    req.end(JSON.stringify(httpInput)); await entered.promise; req.destroy(); await aborted.promise;
    release.resolve(); await lifecycle.whenIdle(); await logger.flush();
    const records = lines.map(line => JSON.parse(line));
    assert.equal(records.filter(r => r.event === 'HTTP_REQUEST_ABORTED').length, 1);
    assert.equal(records.find(r => r.event === 'HTTP_REQUEST_ABORTED').status, null);
    assert.equal(records.filter(r => r.event === 'HTTP_RESPONSE_OUT').length, 0);
    assert.ok(records.some(r => r.event === 'FUNCTION_EXIT' && r.functionName === 'handleAnalysis'));
  } finally { release.resolve(); await app.close(); await logger.close(); }
});

test('shutdown flush includes final handler traces after a client disconnected', async () => {
  const f = capture(), entered = deferred(), release = deferred(), aborted = deferred(), ended = deferred();
  const lifecycle = new Lifecycle(); lifecycle.markReady();
  const analyzer = mockAnalyzer();
  const server = createApp(config, { async analyzeTransaction(input) {
    entered.resolve(); await release.promise; return analyzer.analyzer.analyzeTransaction(input);
  } }, { logger: f.logger, lifecycle }).listen(0, '127.0.0.1');
  await once(server, 'listening');
  const address = server.address(); assert.ok(address && typeof address !== 'string');
  const signals = new EventEmitter(), exits: number[] = [];
  const controller = installShutdown({ server, lifecycle, logger: f.logger, timeoutMs: 10000, signals, exit(code) { exits.push(code); ended.resolve(); } });
  try {
    const req = request(`http://127.0.0.1:${address.port}/api/analyze`, { method: 'POST', headers });
    req.on('error', () => {}); req.on('close', aborted.resolve);
    req.end(JSON.stringify(httpInput)); await entered.promise; req.destroy(); await aborted.promise;
    signals.emit('SIGTERM'); signals.emit('SIGINT');
    assert.deepEqual(exits, []); release.resolve(); await ended.promise;
    assert.deepEqual(exits, [0]);
    const records = f.records();
    const handlerExit = records.findIndex(r => r.event === 'FUNCTION_EXIT' && r.functionName === 'handleAnalysis');
    const shutdownEnd = records.findIndex(r => r.event === 'shutdown_completed');
    assert.ok(handlerExit >= 0 && shutdownEnd > handlerExit);
  } finally { release.resolve(); controller.dispose(); server.closeAllConnections(); await f.logger.close(); }
});

test('business responses continue when file logging cannot initialize', async () => {
  const dir = await fs.mkdtemp(join(tmpdir(), 'support-http-file-failure-')); await fs.writeFile(join(dir, 'file'), 'keep');
  const f = capture({ config: { LOG_DESTINATION: 'file', LOG_DIR: join(dir, 'file') } }), app = await serve(f.logger);
  try {
    const response = await fetch(app.base + '/api/analyze', { method: 'POST', headers, body: JSON.stringify(httpInput) });
    assert.equal(response.status, 200); await response.text(); await f.logger.flush();
    assert.ok(f.errors.some(line => JSON.parse(line).errorCode === 'FILE_WRITE_FAILED'));
  } finally { await app.close(); await f.logger.close(); await fs.rm(dir, { recursive: true, force: true }); }
});
