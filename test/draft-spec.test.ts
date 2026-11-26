import { test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { Analyzer } from '../src/analyzer.js';
import { createApp } from '../src/app.js';
import { readConfig } from '../src/config.js';
import { ServiceError, type LogEntry } from '../src/contracts.js';
import type { Fetch } from '../src/http.js';
import { Providers } from '../src/providers.js';
import { apicAuthConfig, mockApicAuthentication } from './apic-fixtures.js';
import { captureLogs } from './operational-fixtures.js';

const template = 'https://management.example/api/orgs/{org}/drafts/draft-apis/{draft-api-name}/{draft-api-version}/document';
const transactionId = 'synthetic-transaction-123';
const now = new Date('2026-11-26T12:34:56.789Z');
const event = { global_transaction_id: transactionId, datetime: now.toISOString(),
  api_ref: 'maserviceapi:1.0.0', api_name: 'maserviceapi',
  org_id: 'bghs73773gsd', org_name: 'dev', catalog_id: 'j5884j4i98jj', catalog_name: 'internal' };
const document = { openapi: '3.0.3', info: { version: '1.0.0', 'x-ibm-name': 'maserviceapi' }, paths: {} };
const diagnosis = { summary: 'Insufficient evidence', probableCause: 'Unknown', confidence: 'low',
  evidence: [], nextSteps: [], missingInformation: [] };
const env = { LOG_DESTINATION: 'stdout', SERVER_API_KEY: 'synthetic-server-key-at-least-24',
  ...apicAuthConfig, APIC_PLATFORM_URL: 'https://analytics.example', APIC_ANALYTICS_SERVICE: 'analytics',
  APIC_ORG: event.org_id, APIC_CATALOG: event.catalog_id, APIC_SPEC_URL_TEMPLATE: template,
  LLM_URL: 'https://llm.example/completions', LLM_API_KEY: 'synthetic-llm-key', LLM_MODEL: 'mock' };
type Options = { events?: Record<string, unknown>[]; status?: number; timeout?: boolean; rawDocument?: string;
  document?: unknown; config?: Record<string, string>; unauthorizedOnce?: boolean };
function fixture(options: Options = {}) {
  const config = readConfig({ ...env, ...options.config });
  const calls: { url: URL; init?: RequestInit }[] = [];
  let authCalls = 0, documentCalls = 0, clockCalls = 0;
  const resourceFetch: Fetch = async (url, init) => {
    const parsed = new URL(String(url)); calls.push({ url: parsed, init });
    if (parsed.hostname === 'analytics.example') {
      const events = options.events ?? [event];
      return Response.json({ total: events.length, events: events.map((row, i) => ({ id: `event-${i}`, event: row })) });
    }
    if (parsed.hostname === 'management.example') {
      documentCalls++;
      assert.match(parsed.pathname, /^\/api\/orgs\/[^/]+\/drafts\/draft-apis\/[^/]+\/[^/]+\/document$/);
      if (options.timeout) throw new DOMException('Synthetic upstream timeout', 'TimeoutError');
      if (options.unauthorizedOnce && documentCalls === 1) return Response.json({ error: 'expired' }, { status: 401 });
      if (options.rawDocument) return new Response(options.rawDocument);
      return Response.json(options.document ?? document, { status: options.status ?? 200 });
    }
    assert.equal(parsed.hostname, 'llm.example', 'No unconfigured upstream may be contacted');
    return Response.json({ choices: [{ message: { content: JSON.stringify(diagnosis) } }] });
  };
  const fetcher = mockApicAuthentication(resourceFetch, 'synthetic-apic-token', () => authCalls++);
  const providers = new Providers(config, fetcher);
  const logs: LogEntry[] = (options.events ?? [event]).map((row, i) => ({ id: `apic:${i + 1}`, source: 'api-connect', data: { event: row } }));
  return { config, calls, providers, logs, authCalls: () => authCalls, clockCalls: () => clockCalls,
    analyzer: new Analyzer(config, fetcher, () => { clockCalls++; return now; }) };
}
async function retrieve(f: ReturnType<typeof fixture>) {
  const resolved = await f.providers.resolveTransactionApi(f.logs);
  return { ...resolved, document: await f.providers.spec(resolved.apiId, resolved.identity) };
}
const errorCode = (code: string, status = 422) => (error: unknown) =>
  error instanceof ServiceError && error.code === code && error.status === status;

test('draft document uses transaction org_name and split api_ref, even when configured scope uses IDs', async () => {
  const f = fixture({ events: [{ ...event, api_name: 'ignored-name' }] });
  const result = await retrieve(f);
  assert.equal(result.apiId, event.api_ref); assert.deepEqual(result.document, document);
  assert.equal(f.calls.length, 1);
  assert.equal(f.calls[0]!.url.href, 'https://management.example/api/orgs/dev/drafts/draft-apis/maserviceapi/1.0.0/document');
  assert.equal(f.calls[0]!.init?.redirect, 'error');
  assert.equal(new Headers(f.calls[0]!.init?.headers).get('authorization'), 'Bearer synthetic-apic-token');
});

test('draft fallback uses exact api_name and api_version without a catalog listing', async () => {
  for (const api_ref of [undefined, '', 'unusable', 'maserviceapi:1.0.0:extra', 'https://untrusted.example/api']) {
    const f = fixture({ events: [{ ...event, api_ref, api_version: '1.0.0' }],
      config: { APIC_API_LIST_URL_TEMPLATE: 'https://unused.example/apis/{apiName}' } });
    const result = await retrieve(f);
    assert.equal(result.apiId, 'maserviceapi:1.0.0'); assert.deepEqual(result.document, document);
    assert.equal(f.calls.length, 1); assert.equal(f.calls[0]!.url.pathname, '/api/orgs/dev/drafts/draft-apis/maserviceapi/1.0.0/document');
  }
});

test('draft identity aggregates consistent name/version/org metadata across transaction records', async () => {
  const f = fixture({ events: [{ ...event, api_ref: undefined, api_version: '1.0.0', org_name: undefined },
    { ...event, api_ref: undefined, api_name: undefined }] });
  assert.equal((await retrieve(f)).apiId, event.api_ref);
  assert.equal(f.calls.length, 1);
});

test('missing org_name, API name or exact fallback version fails before Management or authentication', async () => {
  for (const row of [{ ...event, org_name: undefined }, { ...event, api_ref: undefined },
    { ...event, api_ref: 'broken', api_version: '' }, { ...event, api_ref: undefined, api_name: undefined, api_version: '1.0.0' },
    { ...event, api_ref: 'broken', api_name: '../../other-org', api_version: '1.0.0' }]) {
    const f = fixture({ events: [row] });
    await assert.rejects(retrieve(f), errorCode('API_IDENTITY_UNRESOLVED'));
    assert.equal(f.calls.length, 0); assert.equal(f.authCalls(), 0);
  }
});

test('conflicting versions, organizations and fallback identities cannot select a draft', async () => {
  for (const events of [[{ ...event, api_version: '2.0.0' }],
    [event, { ...event, api_ref: 'maserviceapi:2.0.0' }],
    [event, { ...event, org_name: 'other' }],
    [{ ...event, api_ref: undefined, api_version: '1.0.0' }, { ...event, api_ref: undefined, api_version: '2.0.0' }]]) {
    const f = fixture({ events });
    await assert.rejects(retrieve(f), errorCode('API_IDENTITY_AMBIGUOUS'));
    assert.equal(f.calls.length, 0);
  }
  const f = fixture({ events: [{ ...event, org_id: 'another-id', org_name: 'another-org' }] });
  await assert.rejects(retrieve(f), errorCode('API_SCOPE_MISMATCH')); assert.equal(f.calls.length, 0);
});

test('draft API version is encoded as a separate path segment without losing build metadata', async () => {
  const f = fixture({ events: [{ ...event, api_ref: 'maserviceapi:1.0.0+build.7' }],
    document: { ...document, info: { ...document.info, version: '1.0.0+build.7' } } });
  await retrieve(f);
  assert.equal(f.calls[0]!.url.pathname, '/api/orgs/dev/drafts/draft-apis/maserviceapi/1.0.0%2Bbuild.7/document');
});

test('draft document HTTP errors and timeouts do not trigger name fallback or TRANSACTION_NOT_FOUND', async () => {
  for (const status of [403, 404, 500]) {
    const f = fixture({ status });
    await assert.rejects(retrieve(f), errorCode('UPSTREAM_HTTP_ERROR', 502));
    assert.equal(f.calls.length, 1);
  }
  const f = fixture({ timeout: true });
  await assert.rejects(retrieve(f), errorCode('UPSTREAM_UNAVAILABLE', 502));
  assert.equal(f.calls.length, 1);
});

test('draft HTTP 401 retries the same exact document once with the shared token manager', async () => {
  const f = fixture({ unauthorizedOnce: true });
  await retrieve(f);
  assert.equal(f.calls.length, 2); assert.equal(f.authCalls(), 2);
  assert.equal(f.calls[0]!.url.href, f.calls[1]!.url.href);
});

test('draft document retains YAML Swagger support and exact specification identity checks', async () => {
  const f = fixture({ rawDocument: 'swagger: "2.0"\ninfo:\n  version: 1.0.0\n  x-ibm-name: maserviceapi\npaths: {}\n' });
  assert.equal((await retrieve(f)).document.swagger, '2.0');
  for (const info of [{ version: '2.0.0' }, { version: '1.0.0', 'x-ibm-name': 'wrong-api' }]) {
    await assert.rejects(retrieve(fixture({ document: { ...document, info } })), errorCode('API_SPEC_IDENTITY_MISMATCH', 502));
  }
  await assert.rejects(retrieve(fixture({ rawDocument: 'broken: [yaml' })), errorCode('INVALID_SPEC', 502));
});

test('HTTP draft workflow preserves transaction-only contract, 14-day scope, output and not-found response', async () => {
  for (const events of [[event], []]) {
    const f = fixture({ events }); const logs = captureLogs();
    const server = createApp(f.config, f.analyzer, { logger: logs.logger }).listen(0, '127.0.0.1');
    await once(server, 'listening'); const address = server.address(); assert.ok(address && typeof address !== 'string');
    const post = (body: unknown) => fetch(`http://127.0.0.1:${address.port}/api/analyze`, {
      method: 'POST', headers: { authorization: `Bearer ${f.config.SERVER_API_KEY}`, 'content-type': 'application/json' }, body: JSON.stringify(body) });
    try {
      assert.equal((await post({ transaction_id: transactionId, api_version: '1.0.0' })).status, 400);
      assert.equal(f.calls.length, 0);
      const response = await post({ transaction_id: transactionId });
      if (events.length) {
        assert.equal(response.status, 200);
        assert.deepEqual(await response.json(), { transactionId, apiId: event.api_ref, diagnosis,
          sources: { splunk: 0, apiConnect: 1, specification: 'API Connect' }, warnings: [] });
        assert.deepEqual(f.calls.map(c => c.url.hostname), ['analytics.example', 'management.example', 'llm.example']);
      } else {
        assert.equal(response.status, 404);
        assert.deepEqual(await response.json(), { error: { code: 'TRANSACTION_NOT_FOUND',
          message: `Transaction '${transactionId}' was not found in API Analytics within the last 14 days.` } });
        assert.equal(f.calls.length, 1);
      }
      assert.equal(f.clockCalls(), 1); assert.equal(f.authCalls(), 1);
      const analytics = f.calls[0]!.url;
      assert.equal(analytics.searchParams.get('end'), now.toISOString());
      assert.equal(analytics.searchParams.get('start'), new Date(+now - 14 * 24 * 60 * 60 * 1000).toISOString());
      assert.match(analytics.pathname, /catalogs\/bghs73773gsd\/j5884j4i98jj\/events$/);
      assert.equal(analytics.searchParams.get('global_transaction_id'), `equals:${transactionId}`);
    } finally { await new Promise<void>(resolve => server.close(() => resolve())); }
  }
});

test('draft URL configuration requires all path placeholders and rejects unknown or misplaced selectors', () => {
  assert.equal(readConfig(env).APIC_SPEC_URL_TEMPLATE, template);
  for (const value of [template.replace('{org}', 'dev'), template.replace('{draft-api-name}', 'api'),
    template.replace('{draft-api-version}', '1.0.0'), template + '?api={apiId}', template + '/{unknown}',
    template.replace('/{org}/', '/dev/') + '?org={org}', template.replace('management.example', '{org}.example')]) {
    assert.throws(() => readConfig({ ...env, APIC_SPEC_URL_TEMPLATE: value }));
  }
  assert.equal(readConfig({ ...env, APIC_SPEC_URL_TEMPLATE: 'https://management.example/spec/{apiId}' }).APIC_SPEC_URL_TEMPLATE,
    'https://management.example/spec/{apiId}');
});
