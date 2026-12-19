import { test } from 'node:test';
import assert from 'node:assert/strict';
import { configuredSecrets, readConfig } from '../src/config.js';
import { transactionSearchWindow } from '../src/contracts.js';
import { Providers } from '../src/providers.js';
import { buildSplunkSearch } from '../src/splunk-search.js';
import { searchSplunk, parseSplunkResponse } from '../src/splunk.js';
import { createLogger } from '../src/logger.js';
import { runWithLogContext } from '../src/observability/context.js';
import { apicAuthConfig } from './apic-fixtures.js';

const env = {
  SERVER_API_KEY: 'test-server-key-at-least-24-chars', APIC_PLATFORM_URL: 'https://platform.example',
  APIC_ANALYTICS_SERVICE: 'analytics', APIC_ORG: 'org', APIC_CATALOG: 'catalog', ...apicAuthConfig,
  APIC_SPEC_URL_TEMPLATE: 'https://platform.example/spec/{apiId}', LLM_URL: 'https://llm.example/chat',
  LLM_API_KEY: 'llm-test-token', LLM_MODEL: 'test', SPLUNK_HOSTNAME: 'https://splunk.example:8089/',
  SPLUNK_TOKEN: 'synthetic-private-token', SPLUNK_INDEX_APIC: 'synthetic_apic', SPLUNK_INDEX_ACE: 'synthetic_ace',
};
const config = readConfig(env), input = { transactionId: 'global:tx-42' };
const provider = { _time: '2026-12-16T14:56:12.753+02:00', index: 'synthetic_ace', caller: ['Test', 'Test'], status: '200' };
const rejection = { ...provider, status: ['400', '400'], _raw: '{"business":"private-rejection"}' };
const failure = { _time: provider._time, index: provider.index, _raw: '{"commonData":{"logLevel":"Error"},"provider":"private-detail"}' };
const scenarioA = [provider, rejection, { ...rejection, index: 'synthetic_apic', status: '400' }];
const scenarioB = [provider, failure, ...['synthetic_ace', 'synthetic_apic'].map(index =>
  ({ ...provider, index, status: '500', _raw: 'private-payload' }))];

test('provider posts one encoded Bearer oneshot, defaults to error details and preserves scenario A', async () => {
  const calls: Request[] = [];
  const client = new Providers(config, async (url, init) => {
    calls.push(new Request(url, init));
    return Response.json({ results: scenarioA.map(e => ({ ...e, wp2_count: '3', extra: { ignored: true } })) });
  });
  assert.deepEqual(await client.splunkEvents(input), scenarioA);
  assert.equal(calls.length, 1);
  const request = calls[0]!;
  assert.equal(request.url, 'https://splunk.example:8089/services/search/jobs');
  assert.equal(request.method, 'POST');
  assert.equal(request.redirect, 'error');
  assert.equal(request.headers.get('authorization'), 'Bearer ' + env.SPLUNK_TOKEN);
  assert.equal(request.headers.get('content-type'), 'application/x-www-form-urlencoded');
  const form = new URLSearchParams(await request.text());
  const search = form.get('search')!;
  assert.ok(search.startsWith('search (index=synthetic_apic OR index=synthetic_ace) "global:tx-42"'));
  assert.match(search, /rex .*raw_status_code.*rex .*raw_return_code.*commonData.logLevel.*eval is_error.*eval _raw = if.*sort 0 _time, exact_time/s);
  assert.deepEqual(Object.fromEntries(form), { search, earliest_time: '-14d', latest_time: 'now', max_count: '201', count: '201', exec_mode: 'oneshot', output_mode: 'json' });
});

test('scenario B preserves the statusless ACE error and full mode keeps successful raw data', async () => {
  const full = scenarioB.map(e => ({ _raw: 'private-success', ...e }));
  for (const mode of ['error-details', 'full-details'] as const) {
    const results = mode === 'full-details' ? full : scenarioB;
    let query = '';
    const events = await searchSplunk(config, { ...input, mode }, async (_, init) => {
      query = (init!.body as URLSearchParams).get('search')!;
      return Response.json({ results });
    });
    assert.deepEqual(events, results);
    assert.equal(query.includes('eval _raw'), mode === 'error-details');
    assert.equal(query.includes('rex field'), true);
  }
});

test('both modes prefer absolute UTC windows over configured relative expressions', async () => {
  const absolute = transactionSearchWindow(new Date('2026-12-01T12:00:00.123Z'));
  for (const mode of ['error-details', 'full-details'] as const) {
    for (const window of [undefined, absolute]) {
      let form = new URLSearchParams();
      assert.deepEqual(await searchSplunk({ ...config, SPLUNK_ET: '-2d@d', SPLUNK_LT: '+1h' },
        { ...input, mode, window }, async (_, init) => {
          form = init!.body as URLSearchParams;
          return Response.json({ results: [], messages: [{ type: 'INFO', text: 'ok' }, { type: 'WARN', text: 'deprecated' }] });
        }), []);
      assert.equal(form.get('earliest_time'), window ? String(Date.parse(window.from) / 1000) : '-2d@d');
      assert.equal(form.get('latest_time'), window ? String(Date.parse(window.to) / 1000) : '+1h');
    }
  }
  await assert.rejects(searchSplunk(config, { ...input, window: { from: absolute.to, to: absolute.from } }), { code: 'INVALID_INPUT' });
});

test('optional settings, origin restrictions and SPL injection defense', async () => {
  assert.ok(configuredSecrets(config).includes(env.SPLUNK_TOKEN));
  const local = readConfig({ ...env, SPLUNK_HOSTNAME: 'http://localhost:8089', SPLUNK_TOKEN: '' });
  await assert.rejects(searchSplunk(local, input), { code: 'SPLUNK_CONFIG' });
  for (const origin of ['http://example.org', 'https://user:pass@example.org', 'https://example.org/s', 'https://example.org?q=x'])
    assert.throws(() => readConfig({ ...env, SPLUNK_HOSTNAME: origin }));
  for (const value of ['*', 'a" | delete', 'a OR index=b', 'a\nb', 'a`b']) {
    assert.throws(() => readConfig({ ...env, SPLUNK_INDEX_ACE: value }));
    assert.throws(() => buildSplunkSearch(value, 'ace', 'id'));
    assert.throws(() => buildSplunkSearch('apic', 'ace', value));
  }
});

test('invalid envelopes, incomplete results and resource bounds fail closed', async () => {
  for (const value of [{}, [], { results: [{}] }, { results: [{ ...provider, status: [{}] }] }])
    assert.throws(() => parseSplunkResponse(JSON.stringify(value)), { code: 'SPLUNK_INVALID_RESPONSE' });
  for (const patch of [{ preview: true }, { isPartial: true }, { isDone: false }, { init_offset: 1 }, { truncated: true }, { resultCount: 2 },
    { results: [{ ...provider, wp2_count: '2' }] }, { messages: [{ type: 'WARN', text: 'Results truncated' }] }])
    assert.throws(() => parseSplunkResponse(JSON.stringify({ results: [], ...patch })), { code: 'SPLUNK_INCOMPLETE' });
  assert.equal(parseSplunkResponse(JSON.stringify({ results: Array(200).fill(provider) })).length, 200);
  await assert.rejects(searchSplunk(config, input, async () => Response.json({ results: Array(201).fill(provider) })), { code: 'LOG_LIMIT_EXCEEDED' });
  await assert.rejects(searchSplunk({ ...config, SPLUNK_MAX_RESPONSE_BYTES: 1048576 }, input, async () => new Response('x'.repeat(1048577))), { code: 'UPSTREAM_TOO_LARGE' });
});

test('debug logs correlate searches without credentials, diagnostics text or response bodies', async () => {
  let logs = '';
  const logger = createLogger({ config: { LOG_LEVEL: 'trace', LOG_DESTINATION: 'stdout', LOG_HTTP_BODY: 'all' },
    stdout: line => { logs += line; } });
  const secret = 'private-payload ' + env.SPLUNK_TOKEN;
  await runWithLogContext(logger, async () => {
    await searchSplunk(config, input, async () => Response.json({ results: scenarioB }));
    for (const [status, code] of [[401, 'UNAUTHORIZED'], [403, 'FORBIDDEN'], [429, 'RATE_LIMITED'], [503, 'SERVER_ERROR'],
      [206, 'INCOMPLETE'], [200, 'INVALID_JSON']] as const) {
      let calls = 0;
      await assert.rejects(searchSplunk(config, input, async () => {
        calls++;
        return new Response(secret, { status });
      }), { code: 'SPLUNK_' + code });
      assert.equal(calls, 1);
    }
    await assert.rejects(searchSplunk(config, input, async () =>
      Response.json({ messages: [{ type: 'ERROR', text: secret }], results: [] })), { code: 'SPLUNK_SEARCH_ERROR' });
    for (const [cause, code] of [['CERT_HAS_EXPIRED', 'TLS'], ['ECONNRESET', 'CONNECTION'], ['ETIMEDOUT', 'TIMEOUT']])
      await assert.rejects(searchSplunk(config, input, async () => { throw new Error(secret, { cause: { code: cause } }); }),
        { code: 'SPLUNK_' + code });
  });
  await logger.close();
  assert.doesNotMatch(logs, /private-|HTTP_RESPONSE_BODY_IN|Bearer |global:tx-42/);
  const records = logs.trim().split('\n').map(line => JSON.parse(line));
  assert.equal(new Set(records.map(r => r.requestId)).size, 1);
  assert.ok(records.some(r => r.event === 'SPLUNK_SEARCH_COMPLETED' && r.eventCount === 4 && r.status === 200));
  assert.ok(records.some(r => r.event === 'SPLUNK_SEARCH_FAILED' && r.errorCode === 'SPLUNK_TLS'));
});

test('CR-01: both modes test every signal independently before raw suppression', () => {
  for (const mode of ['error-details', 'full-details'] as const) {
    const spl = buildSplunkSearch('apic', 'ace', 'id', mode);
    const predicate = spl.split('\n').find(line => line.startsWith('| eval is_error'))!;
    for (const key of ['status_code', 'raw_status_code', 'returnCode', 'raw_return_code',
      'log_level', 'error_code', 'error_message'])
      assert.ok(predicate.includes('isnotnull(mvfind(' + key + ','));
    assert.doesNotMatch(predicate, /coalesce|mvfind\(status,/);
    assert.equal(spl.match(/max_match=0/g)?.length, 2);
    assert.equal(spl.includes('eval _raw = if(is_error=1, _raw, null())'), mode === 'error-details');
  }
});

test('CR-03: delivery counts, upstream uncertainty and explicit truncation stay distinct', async () => {
  const { buildTransactionContext } = await import('../src/transaction/context-builder.js');
  const counted = { ...provider, wp2_count: '2' };
  for (const [results, expected] of [[[], 'EMPTY'], [[provider], 'MISSING'],
    [[counted, provider], 'PARTIAL'], [[counted, counted], 'MATCHED']] as const) {
    const rows = await searchSplunk(config, input, async () => Response.json({ results, resultCount: results.length }));
    assert.equal(rows.length, results.length);
    const { dataAvailability } = buildTransactionContext(rows, input.transactionId, config).context;
    assert.equal(dataAvailability.countState, expected);
    assert.equal(dataAvailability.upstreamCompleteness, 'UNKNOWN');
  }
  for (const payload of [{ truncated: true }, { isTruncated: true }])
    assert.throws(() => parseSplunkResponse(JSON.stringify({ ...payload, results: [] })),
      { code: 'SPLUNK_INCOMPLETE', searchState: 'TRUNCATED' });
  for (const patch of [{ resultCount: '0' }, { results: [counted] }, { partial: true }])
    assert.throws(() => parseSplunkResponse(JSON.stringify({ results: [provider], ...patch })),
      { code: 'SPLUNK_INCOMPLETE', searchState: 'INCOMPLETE' });
  assert.throws(() => parseSplunkResponse('{"results":[],"resultCount":""}'), { code: 'SPLUNK_INVALID_RESPONSE' });
});

test('CR-04: Zod boundaries and defaults for Splunk only', () => {
  assert.equal(config.SPLUNK_MAX_RESPONSE_BYTES, 5242880);
  assert.equal(config.SPLUNK_MAX_EVENTS, 200);
  for (const [key, min, max] of [['SPLUNK_MAX_EVENTS', 1, 1000], ['SPLUNK_MAX_RESPONSE_BYTES', 1024, 10485760]] as const) {
    for (const n of [min, max]) assert.equal(readConfig({ ...env, [key]: String(n) })[key], n);
    for (const n of [min - 1, max + 1, min + .5, NaN]) assert.throws(() => readConfig({ ...env, [key]: String(n) }));
  }
  assert.throws(() => buildSplunkSearch('a', 'b', 'tx', 'full-details', Infinity));
});

test('CR-04: custom event boundary covers SPL, form, parser and context', async () => {
  const { buildTransactionContext } = await import('../src/transaction/context-builder.js');
  for (const limit of [1, 201]) {
    const custom = { ...config, SPLUNK_MAX_EVENTS: limit };
    const results = Array(limit).fill(provider);
    let form = new URLSearchParams();
    const rows = await searchSplunk(custom, input, async (_, init) => {
      form = init!.body as URLSearchParams;
      return Response.json({ results });
    });
    assert.ok(form.get('search')?.includes('| head ' + (limit + 1) + '\n'));
    for (const key of ['max_count', 'count']) assert.equal(form.get(key), String(limit + 1));
    assert.equal(buildTransactionContext(rows, input.transactionId, custom).context.unverifiedEvents.length, limit);
    results.push(provider);
    await assert.rejects(searchSplunk(custom, input, async () => Response.json({ results })),
      { code: 'LOG_LIMIT_EXCEEDED', message: 'More than ' + limit + ' Splunk events' });
    assert.throws(() => buildTransactionContext(results, input.transactionId, custom), { code: 'LOG_LIMIT_EXCEEDED' });
  }
});

test('CR-04: streamed UTF-8 response at byte limit and one byte over', async () => {
  const custom = { ...config, SPLUNK_MAX_RESPONSE_BYTES: 1024 };
  const text = '{"results":[],"extra":"é"}';
  const bytes = Buffer.from(text + ' '.repeat(1024 - Buffer.byteLength(text)));
  const response = (extra: boolean) => new Response(new ReadableStream({
    start(controller) {
      controller.enqueue(bytes.subarray(0, 512));
      controller.enqueue(bytes.subarray(512));
      if (extra) controller.enqueue(Buffer.from(' '));
      controller.close();
    },
  }));
  assert.deepEqual(await searchSplunk(custom, input, async () => response(false)), []);
  await assert.rejects(searchSplunk(custom, input, async () => response(true)),
    { code: 'UPSTREAM_TOO_LARGE', message: 'Splunk response exceeds 1024 bytes' });
});

test('CR-07: allow only known Splunk service codes and discard untrusted transport details', async () => {
  const { safeErrorCode } = await import('../src/logger.js');
  const { ServiceError } = await import('../src/contracts.js');
  for (const code of ['UNAUTHORIZED', 'FORBIDDEN', 'RATE_LIMITED', 'HTTP_ERROR', 'SERVER_ERROR', 'TIMEOUT',
    'TLS', 'CONNECTION', 'INVALID_JSON', 'INVALID_RESPONSE', 'SEARCH_ERROR', 'INCOMPLETE', 'CONFIG']
    .map(s => 'SPLUNK_' + s).concat(['LOG_LIMIT_EXCEEDED', 'UPSTREAM_TOO_LARGE', 'INVALID_INPUT']))
    assert.equal(safeErrorCode(new ServiceError(code, 'private')), code);
  assert.equal(safeErrorCode(new ServiceError('SPLUNK_private', 'private')), 'INTERNAL_ERROR');
  let logs = '';
  const logger = createLogger({ config: { LOG_LEVEL: 'trace', LOG_DESTINATION: 'stdout' }, stdout: line => { logs += line; } });
  await runWithLogContext(logger, () => assert.rejects(searchSplunk(config, input, async () => {
    throw Object.assign(new Error('private-diagnostic'), { code: 'SPLUNK_private', payload: env.SPLUNK_TOKEN });
  }), { code: 'SPLUNK_CONNECTION' }));
  await logger.close();
  assert.match(logs, /SPLUNK_CONNECTION/);
  assert.doesNotMatch(logs, /private|Bearer/);
});

test('WP7 generated SPL reconciles extracted and nested values before classifying and trimming raw',()=>{
  const query = buildSplunkSearch('api','ace','tx');
  for (const [field,alias] of Object.entries({ace_transaction_id:'commonData.transactionId',
    global_transaction_id:'commonData.globalTransactionId',common_transaction_id:'commonData.commonTransactionId',
    log_level:'commonData.logLevel',error_code:'errorCode',error_message:'errorMessage'})) {
    const line = query.split('\n').find(s=>s.startsWith('| eval '+field+' = '))!;
    assert.ok(line.includes('coalesce(mvdedup(mvappend('+field+', '));
    assert.ok(line.includes(alias) && line.includes(')), '+field+', '));
    assert.ok(query.indexOf(line)<query.indexOf('eval is_error'));
  }
  assert.match(query,/mvfind\(is_error, "\^1\$"\)/);
  assert.ok(query.indexOf('eval is_error')<query.indexOf('eval _raw = if(is_error=1, _raw, null())'));
  assert.ok(!query.includes('| where is_error'));
});

test('WP7 original status survives projection and independently retains error raw',()=>{
  for (const mode of ['error-details','full-details'] as const) {
    const lines = buildSplunkSearch('api','ace','id',mode).split('\n| ');
    const capture = lines.indexOf('eval original_status = status');
    const classify = lines.findIndex(line=>line.startsWith('eval is_error'));
    assert.ok(capture>=0 && capture<classify);
    assert.ok(lines[classify]!.includes('mvfind(original_status,'));
    assert.ok(lines.some(line=>line.startsWith('eval status = coalesce(original_status, ')));
    assert.ok(lines.at(-1)!.includes(', original_status,'));
    if (mode==='error-details') assert.ok(lines.indexOf('eval _raw = if(is_error=1, _raw, null())')>classify);
  }
});

test('WP7 synthetic projection keeps original status separate from provider candidates',async()=>{
  const { buildTransactionContext } = await import('../src/transaction/context-builder.js');
  const original = '500 Internal Server Error';
  const rows = parseSplunkResponse(JSON.stringify({results:[
    {...provider,global_transaction_id:input.transactionId,original_status:original,status:original,
      returnCode:'200',is_error:1,_raw:'{"errorCode":"synthetic"}'},
    {...provider,global_transaction_id:input.transactionId,status:'400',returnCode:'400',is_error:1},
  ]}));
  assert.equal(rows[0]!.original_status,original);
  const events = buildTransactionContext(rows,input.transactionId,config).context.events;
  assert.equal(events[0]!.originalStatus,original);
  assert.deepEqual([...events[0]!.statusCandidates].sort(),[200,500]);
  assert.ok(events[0]!.errorIndicators.some(i=>i.type==='SPL_ERROR_FLAG'));
  assert.equal(events[1]!.httpStatus,undefined);
  assert.equal(events[1]!.statusCertainty,'CANDIDATE');
});
