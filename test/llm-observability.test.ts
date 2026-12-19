import './synthetic-connector.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { requestCompletion, LLM_SIZE_INSTRUCTION } from '../src/llm.js';
import { createLogger } from '../src/logger.js';
import { runWithLogContext } from '../src/observability/context.js';
import { createApp } from '../src/app.js';
import { Analyzer } from '../src/analyzer.js';
import type { Fetch } from '../src/http.js';
import { config, headers, httpInput } from './operational-fixtures.js';
import { mockApicAuthentication } from './apic-fixtures.js';

const context = { logs: [], spec: {}, validationFindings: [],
  sanitization: { policyVersion: 1 as const, shapeIsNotValidationEquivalent: true, validationScope: 'individual constraints only' } };
const completion = (content: string): Fetch => async () => Response.json({ success: true, response: content });
for (const [label, text, limit, exceeds] of [
  ['below', 'x'.repeat(31), 32, false], ['exact', 'x'.repeat(32), 32, false], ['above', 'x'.repeat(33), 32, true],
  ['multibyte-below', 'é'.repeat(7) + 'a', 16, false], ['multibyte-exact', '😀'.repeat(4), 16, false], ['multibyte-above', '😀'.repeat(4) + 'a', 16, true],
] as const) test(`generated content byte limit: ${label}`, async () => {
  const cfg = { ...config, LLM_MAX_RESPONSE_BYTES: limit };
  if (exceeds) await assert.rejects(() => requestCompletion(cfg, completion(text), 'system', context), { code: 'LLM_RESPONSE_TOO_LARGE' });
  else assert.equal(await requestCompletion(cfg, completion(text), 'system', context), text);
});

test('default 2 MiB permits exactly 2097152 generated UTF-8 bytes and rejects one byte more', async () => {
  const limit = 2097152;
  const content = JSON.stringify({ text: 'x'.repeat(limit - Buffer.byteLength(JSON.stringify({ text: '' }))) });
  assert.equal(Buffer.byteLength(content), limit);
  const result = await requestCompletion(config, completion(content), 'system', context); assert.equal(Buffer.byteLength(result), limit);
  assert.equal(JSON.parse(result).text.length, JSON.parse(content).text.length);
  await assert.rejects(() => requestCompletion(config, completion(content + ' '), 'system', context), { code: 'LLM_RESPONSE_TOO_LARGE' });
});

test('prompt preserves instructions and byte limit; connector request uses two base64 files', async () => {
  const text = JSON.stringify({ summary: 'No evidence', confidence: 'low' });
  let body: any;
  const fetcher: Fetch = async (_url, init) => { body = JSON.parse(String(init?.body)); return Response.json({ success: true, response: text }); };
  assert.equal(await requestCompletion(config, fetcher, 'existing system instructions', context), text);
  assert.ok(body.text.startsWith('existing system instructions'));
  assert.ok(body.text.includes(LLM_SIZE_INSTRUCTION));
  assert.deepEqual(Object.keys(body).sort(), ['files', 'text']);
  assert.equal(body.files.length, 2);
  assert.deepEqual(JSON.parse(Buffer.from(body.files[0].data, 'base64').toString('utf8')),
    { logs: [], validationFindings: [], sanitization: context.sanitization });
  assert.deepEqual(JSON.parse(Buffer.from(body.files[1].data, 'base64').toString('utf8')), context.spec);
  for (const file of body.files) assert.equal(file.mimeType, 'text/plain');
});

test('oversized generated content is rejected before response-body logging, with safe diagnostics', async () => {
  const out: string[] = [];
  const logger = createLogger({ config: { LOG_DESTINATION: 'stdout' }, stdout: line => { out.push(line); } });
  try {
    await runWithLogContext(logger, async () => {
      await assert.rejects(() => requestCompletion({ ...config, LLM_MAX_RESPONSE_BYTES: 32 }, completion('private-oversized-content-'.repeat(50)), 'system', context), { code: 'LLM_RESPONSE_TOO_LARGE' });
    });
    await logger.flush();
    const records = out.map(line => JSON.parse(line));
    assert.ok(records.some(r => r.event === 'LLM_RESPONSE_LIMIT' && r.generatedBytes > r.limitBytes));
    assert.equal(records.filter(r => r.event === 'HTTP_RESPONSE_BODY_IN').length, 0);
    assert.ok(!out.join('').includes('private-oversized-content'));
  } finally { await logger.close(); }
});

test('LLM transport byte cap is enforced incrementally and cancels an oversized response stream', async () => {
  let cancelled = false;
  const fetcher: Fetch = async () => new Response(new ReadableStream({
    pull(controller) { controller.enqueue(new Uint8Array(6 * 32 + 65536 + 1)); }, cancel() { cancelled = true; },
  }));
  await assert.rejects(() => requestCompletion({ ...config, LLM_MAX_RESPONSE_BYTES: 32 }, fetcher, 'system', context), { code: 'LLM_RESPONSE_TOO_LARGE' });
  assert.equal(cancelled, true);
});

test('LLM generated-size violations preserve the HTTP error envelope and do not expose payloads', async () => {
  const out: string[] = [];
  const logger = createLogger({ config: { LOG_DESTINATION: 'stdout' }, stdout: line => { out.push(line); } });
  const cfg = { ...config, LLM_MAX_RESPONSE_BYTES: 32 };
  const fetcher: Fetch = async url => {
    const u = new URL(String(url));
    if (u.pathname.startsWith('/analytics/')) return Response.json({ total: 1, events: [{ id: 'event', event: {
      global_transaction_id: httpInput.transaction_id, datetime: u.searchParams.get('end'), api_ref: 'sample:1.0', org_name: cfg.APIC_ORG, catalog_name: cfg.APIC_CATALOG,
    } }] });
    if (u.pathname.startsWith('/spec/')) return Response.json({ openapi: '3.0.3', info: { version: '1.0' }, paths: {} });
    return Response.json({ success: true, response: 'private-large-payload'.repeat(100) });
  };
  const server = createApp(cfg, new Analyzer(cfg, mockApicAuthentication(fetcher)), { logger }).listen(0, '127.0.0.1'); await once(server, 'listening');
  const addr = server.address(); assert.ok(addr && typeof addr !== 'string');
  try {
    const response = await fetch(`http://127.0.0.1:${addr.port}/api/analyze`, { method: 'POST', headers, body: JSON.stringify(httpInput) });
    assert.equal(response.status, 502); assert.equal((await response.json()).error.code, 'LLM_RESPONSE_TOO_LARGE');
    await logger.flush(); assert.ok(!out.join('').includes('private-large-payload'));
  } finally { await new Promise<void>(resolve => server.close(() => resolve())); await logger.close(); }
});
