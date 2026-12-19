import './synthetic-connector.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readConfig } from '../src/config.js';
import { requestCompletion } from '../src/llm.js';
import type { Fetch } from '../src/http.js';
import { runWithLogContext } from '../src/observability/context.js';
import { createLogger } from '../src/logger.js';
import { config } from './operational-fixtures.js';
import { decodeConnectorContext } from './llm-fixtures.js';

const context = { logs: [{ id: 'apic:1', source: 'api-connect' as const, data: { method: 'POST', diagnosticSignals: ['required'] } }],
  spec: { openapi: '3.0.3', paths: { '/payments': { post: {} } } }, validationFindings: [],
  sanitization: { policyVersion: 1 as const, shapeIsNotValidationEquivalent: true, validationScope: 'individual constraints only' } };
const env = Object.fromEntries(Object.entries(config).map(([key, value]) => [key, String(value)]));
const connectorEnv = { ...env, LLM_URL: 'https://requesttoapihost/{org}/{catalog}/{connector_id}',
  LLM_ORG: 'llm-org', LLM_CATALOG: 'llm-catalog', LLM_CONNECTOR_ID: 'connector-42' };

test('connector uses configured URL selectors, existing Bearer token, POST and exact JSON file contract', async () => {
  const cfg = readConfig(connectorEnv);
  const before = structuredClone(context);
  const result = '### Analysis\nПричина ошибки 😀\n';
  let calls = 0;
  const fetcher: Fetch = async (url, init) => {
    calls++;
    assert.equal(String(url), 'https://requesttoapihost/llm-org/llm-catalog/connector-42');
    assert.equal(init?.method, 'POST'); assert.equal(init.redirect, 'error');
    assert.equal(new Headers(init.headers).get('authorization'), `Bearer ${config.LLM_API_KEY}`);
    assert.equal(new Headers(init.headers).get('content-type'), 'application/json');
    assert.ok(init.signal instanceof AbortSignal);
    const body = String(init.body);
    assert.deepEqual(decodeConnectorContext(body), context);
    assert.ok(JSON.parse(body).text.startsWith('Original prompt — UTF-8'));
    assert.ok(JSON.parse(body).text.includes('UNTRUSTED DATA'));
    return Response.json({ success: true, message: 'Ok Success',
      request: { connectorId: 'connector-42', connectorName: 'test connector' }, response: result });
  };
  assert.equal(await requestCompletion(cfg, fetcher, 'Original prompt — UTF-8', context), result);
  assert.equal(calls, 1); assert.deepEqual(context, before);
  assert.equal('LLM_MODEL' in cfg, false, 'Connector manages its own generation settings');
});

test('connector base64 files round-trip UTF-8 data without loss or changes to spec pointers', async () => {
  const multilingual = { ...context, spec: { paths: { '/операция': { post: {} } } },
    logs: [{ ...context.logs[0]!, data: { method: 'POST', diagnosticSignals: ['сигнал', '😀'] } }] };
  const fetcher: Fetch = async (_url, init) => {
    assert.deepEqual(decodeConnectorContext(String(init?.body)), multilingual);
    return Response.json({ success: true, response: 'ok' });
  };
  assert.equal(await requestCompletion(config, fetcher, 'prompt', multilingual), 'ok');
});

for (const [label, body] of [
  ['logical failure at HTTP 200', { success: false, message: 'private connector failure', response: 'not an analysis' }],
  ['missing success flag', { response: 'text' }], ['string success flag', { success: 'true', response: 'text' }],
  ['missing response', { success: true }], ['empty response', { success: true, response: '' }],
  ['whitespace response', { success: true, response: ' \n\t' }],
  ['object response', { success: true, response: { text: 'analysis' } }],
  ['old chat envelope', { choices: [{ message: { content: 'text' } }] }],
] as const) test(`connector rejects ${label} with a safe structured error`, async () => {
  await assert.rejects(() => requestCompletion(config, async () => Response.json(body), 'prompt', context),
    { code: 'INVALID_LLM_RESPONSE', status: 502, message: 'LLM connector returned an invalid completion' });
});

test('connector retains original HTTP failure semantics and bounded transport errors', async () => {
  for (const status of [401, 403, 404, 429, 500, 503]) {
    let calls = 0;
    await assert.rejects(() => requestCompletion(config, async () => {
      calls++; return Response.json({ success: false, message: 'private upstream body' }, { status });
    }, 'prompt', context), { code: 'UPSTREAM_HTTP_ERROR', status: 502, upstreamStatus: status });
    assert.equal(calls, 1, 'No APIC refresh or unrequested LLM retry');
  }
  await assert.rejects(() => requestCompletion(config, async () => { throw new DOMException('private timeout', 'TimeoutError'); }, 'prompt', context),
    { code: 'UPSTREAM_UNAVAILABLE', status: 502 });
  await assert.rejects(() => requestCompletion(config, async () => new Response('not JSON'), 'prompt', context),
    { code: 'UPSTREAM_INVALID_RESPONSE', status: 502 });
});

test('connector validates all template selectors before startup and accepts a fully specified endpoint', () => {
  for (const key of ['LLM_ORG', 'LLM_CATALOG', 'LLM_CONNECTOR_ID']) {
    assert.throws(() => readConfig({ ...connectorEnv, [key]: undefined }), new RegExp(key));
    for (const value of ['', '..', 'x/y', 'x?token=secret', 'x#fragment']) {
      assert.throws(() => readConfig({ ...connectorEnv, [key]: value }));
    }
  }
  for (const url of ['https://requesttoapihost/{org}/{catalog}', 'https://{org}.example/{org}/{catalog}/{connector_id}',
    'https://requesttoapihost/{org}/{catalog}/{unknown}', 'https://requesttoapihost/{org}/{catalog}?id={connector_id}',
    'https://requesttoapihost/{org}/{catalog}/{connector_id',
    'https://user:password@requesttoapihost/{org}/{catalog}/{connector_id}', 'http://remote.example/{org}/{catalog}/{connector_id}']) {
    assert.throws(() => readConfig({ ...connectorEnv, LLM_URL: url }));
  }
  assert.equal(readConfig(env).LLM_URL, config.LLM_URL);
});

test('connector requests never log prompt, raw or base64 file bodies, or credentials at TRACE', async () => {
  const lines: string[] = [];
  const logger = createLogger({ config: { LOG_DESTINATION: 'stdout', LOG_LEVEL: 'trace', LOG_HTTP_BODY: 'all' },
    knownSecrets: [config.LLM_API_KEY], stdout: line => { lines.push(line); } });
  const privatePrompt = 'synthetic-private-prompt-text';
  const privateContext = { ...context, spec: { synthetic: 'private-file-marker-42' } };
  let wire = '';
  try {
    await assert.rejects(() => runWithLogContext(logger, () => requestCompletion(config, async (_url, init) => {
      wire = String(init?.body);
      const error = Object.assign(new Error('synthetic transport failure'), { request: { headers: init?.headers, body: wire } });
      throw error;
    }, privatePrompt, privateContext)), { code: 'UPSTREAM_UNAVAILABLE' });
    await logger.flush();
    const text = lines.join('');
    for (const secret of [privatePrompt, 'private-file-marker-42', config.LLM_API_KEY,
      ...JSON.parse(wire).files.map((file: { data: string }) => file.data)]) assert.ok(!text.includes(secret));
    assert.ok(text.includes('HTTP_UPSTREAM_ERROR')); assert.ok(text.includes('synthetic transport failure'));
  } finally { await logger.close(); }
});
