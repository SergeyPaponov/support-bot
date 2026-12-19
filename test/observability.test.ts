import './synthetic-connector.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createApp } from '../src/app.js';
import { createLogger, safeErrorCode } from '../src/logger.js';
import { Lifecycle } from '../src/lifecycle.js';
import { ServiceError } from '../src/contracts.js';
import { readConfig } from '../src/config.js';
import { config, input, httpInput, headers, sensitive, captureLogs, mockAnalyzer } from './operational-fixtures.js';

function assertSafe(text: string) { for (const value of sensitive.filter((_, index) => index !== 5)) assert.ok(!text.includes(value), `Sensitive value was logged: ${value}`); }
async function serve(analyzer = mockAnalyzer().analyzer, lifecycle?: Lifecycle) {
  const logs = captureLogs();
  const server = createApp(config, analyzer, { logger: logs.logger, lifecycle }).listen(0, '127.0.0.1');
  await once(server, 'listening');
  const address = server.address(); assert.ok(address && typeof address !== 'string');
  return { logs, base: `http://127.0.0.1:${address.port}`, async close() {
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  } };
}

test('JSON logger emits only allowed operational fields/tokens, generated IDs and deterministic durations', async () => {
  const out: string[] = [], err: string[] = []; let now = 100;
  const logger = createLogger({ config: { LOG_DESTINATION: 'stdout' }, stdout: l => { out.push(l); }, stderr: l => { err.push(l); }, now: () => now, timestamp: () => new Date('2026-11-01T00:00:00Z') });
  const log = logger.operation('REST'); now = 125;
  log.log('analysis_completed', 'success');
  log.log('analysis_failed', 'failure', sensitive.join('\n'));
  log.log('analysis_failed', 'failure', { toJSON() { throw new Error('Must not serialize untrusted data'); } });
  await logger.flush();
  const record = JSON.parse(out[0]!);
  assert.deepEqual(Object.keys(record).sort(), ['timestamp', 'level', 'event', 'requestId', 'interface', 'durationMs', 'outcome', 'errorCode'].sort());
  assert.equal(record.timestamp, '2026-11-01T00:00:00.000Z');
  assert.equal(record.durationMs, 25); assert.equal(record.errorCode, null); assert.equal(record.level, 'info');
  assert.match(record.requestId, /^[0-9a-f-]{36}$/);
  assert.equal(err.length, 0);
  for (const line of out.slice(1)) { assert.equal(JSON.parse(line).level, 'error'); assert.equal(JSON.parse(line).errorCode, 'INTERNAL_ERROR'); }
  assert.equal(safeErrorCode(new ServiceError(sensitive[0]!, sensitive.join(' '))), 'INTERNAL_ERROR');
  assert.equal(safeErrorCode(new Error(sensitive.join(' '))), 'INTERNAL_ERROR');
  // Runtime bypass of TS types still cannot inject content into token fields.
  const unsafe = logger.operation(sensitive[0] as 'REST');
  unsafe.log(sensitive[1] as 'analysis_failed', sensitive[2] as 'failure', sensitive[3]);
  unsafe.log('analysis_failed', 'failure', 'UPSTREAM_HTTP_ERROR');
  await logger.flush();
  assert.equal(JSON.parse(out.at(-1)!).errorCode, 'UPSTREAM_HTTP_ERROR');
  assert.notEqual(JSON.parse(out.at(-1)!).requestId, record.requestId);
  assertSafe([...out, ...err].join(''));
  await logger.close();
});

test('broken logging sink cannot change request behavior', () => {
  const logger = createLogger({ config: { LOG_DESTINATION: 'stdout' }, stdout() { throw new Error('sink'); }, stderr() { throw new Error('sink'); } });
  assert.doesNotThrow(() => logger.operation('REST').log('analysis_failed', 'failure', 'INTERNAL_ERROR'));
});

for (const fail of [false, true]) test(`REST ${fail ? 'failure' : 'success'} has exactly one safe completion record`, async () => {
  const app = await serve(mockAnalyzer({ fail }).analyzer);
  try {
    const response = await fetch(`${app.base}/api/analyze?token=private-query`, { method: 'POST', headers: { ...headers, 'x-request-id': sensitive[6]! }, body: JSON.stringify(httpInput) });
    assert.equal(response.status, fail ? 502 : 200);
    const body = await response.json();
    if (!fail) assert.equal(body.transactionId, input.transactionId);
    const records = app.logs.records(); assert.equal(records.length, 1);
    assert.equal(records[0].interface, 'REST');
    assert.equal(records[0].event, fail ? 'analysis_failed' : 'analysis_completed');
    assert.equal(records[0].errorCode, fail ? 'UPSTREAM_UNAVAILABLE' : null);
    assert.equal(app.logs.err.length, 0);
    assertSafe(app.logs.text());
  } finally { await app.close(); }
});

test('logging preserves Express case-insensitive and trailing-slash REST route compatibility', async () => {
  const app = await serve();
  try {
    for (const path of ['/api/analyze/', '/API/ANALYZE']) {
      const response = await fetch(app.base + path, { method: 'POST', headers, body: JSON.stringify(httpInput) });
      assert.equal(response.status, 200); assert.equal((await response.json()).transactionId, input.transactionId);
    }
    assert.equal(app.logs.records().length, 2); assertSafe(app.logs.text());
  } finally { await app.close(); }
});

test('REST auth, malformed JSON and Origin failures are logged without input/header content', async () => {
  const app = await serve();
  try {
    const requests = [
      { headers: {}, body: sensitive.join(' '), status: 401, code: 'UNAUTHORIZED' },
      { headers: { ...headers, origin: 'https://upstream.example/path?token=private-query' }, body: '{}', status: 403, code: 'ORIGIN_FORBIDDEN' },
      { headers, body: '{"private-request-body":', status: 400, code: 'INVALID_BODY' },
    ];
    for (const req of requests) {
      const r = await fetch(app.base + '/api/analyze', { method: 'POST', headers: req.headers, body: req.body });
      assert.equal(r.status, req.status); await r.text();
      assert.equal(app.logs.records().at(-1).errorCode, req.code);
    }
    assert.equal(app.logs.records().length, requests.length); assertSafe(app.logs.text());
  } finally { await app.close(); }
});

test('REST input validation failures retain the public error envelope and log safe INVALID_INPUT', async () => {
  const app = await serve();
  try {
    const r = await fetch(app.base + '/api/analyze', { method: 'POST', headers, body: JSON.stringify({ ...httpInput, customerId: sensitive[6] }) });
    assert.equal(r.status, 400); assert.equal((await r.json()).error.code, 'INVALID_INPUT');
    assert.equal(app.logs.records().length, 1); assert.equal(app.logs.records()[0].errorCode, 'INVALID_INPUT');
    assertSafe(app.logs.text());
  } finally { await app.close(); }
});

test('public readiness transitions, unchanged healthz and rejection of REST work during initialization/draining', async () => {
  const lifecycle = new Lifecycle(); const mock = mockAnalyzer();
  const app = await serve(mock.analyzer, lifecycle);
  try {
    for (const phase of ['initializing', 'ready', 'draining', 'stopped']) {
      if (phase === 'ready') assert.equal(lifecycle.markReady(), true);
      if (phase === 'draining') lifecycle.drain();
      if (phase === 'stopped') lifecycle.stop();
      const health = await fetch(`${app.base}/healthz`);
      assert.equal(health.status, 200); assert.deepEqual(await health.json(), { status: 'ok' });
      const ready = await fetch(`${app.base}/readyz`);
      assert.equal(ready.status, phase === 'ready' ? 200 : 503);
      assert.deepEqual(await ready.json(), { status: phase === 'ready' ? 'ready' : 'not_ready' });
      assert.equal(mock.calls(), 0, 'probes never call dependencies');
      if (phase !== 'ready') {
        const r = await fetch(app.base + '/api/analyze', { method: 'POST', headers, body: JSON.stringify(httpInput) });
        assert.equal(r.status, 503); assert.equal((await r.json()).error.code, phase === 'initializing' ? 'NOT_READY' : 'DRAINING');
        if (phase !== 'initializing') assert.equal(lifecycle.markReady(), false);
      }
    }
    assertSafe(app.logs.text());
  } finally { await app.close(); }
});

test('shutdown budget defaults to 90000 and rejects invalid/overflow timer values', () => {
  const env = Object.fromEntries(Object.entries(config).map(([k, v]) => [k, String(v)]));
  delete env.SHUTDOWN_TIMEOUT_MS;
  assert.equal(readConfig(env).SHUTDOWN_TIMEOUT_MS, 90000);
  assert.equal(readConfig({ ...env, SHUTDOWN_TIMEOUT_MS: '120000' }).SHUTDOWN_TIMEOUT_MS, 120000);
  for (const value of ['0', '-1', 'NaN', '1.5', '2147483648']) assert.throws(() => readConfig({ ...env, SHUTDOWN_TIMEOUT_MS: value }));
});
