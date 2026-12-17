import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadPolicy, policySchema, type Policy, type TransactionRule } from '../src/sanitization/policy.js';
import { sanitizeTransaction } from '../src/sanitization/transaction-sanitizer.js';
import { buildTransactionContext } from '../src/transaction/context-builder.js';
import { createLogger } from '../src/logger.js';
import { runWithLogContext } from '../src/observability/context.js';
import { traceFunction } from '../src/observability/tracing.js';
import type { SplunkRow } from '../src/splunk.js';
import type { Limits } from '../src/sanitization/formats.js';

const mapping = { SPLUNK_INDEX_ACE: 'ace', SPLUNK_INDEX_APIC: 'api' };
const global = 'secret-global-id';
const secret = 'SECRET999';
const customer = '991234567';
const account = '889999999';
const config = { SPLUNK_TOKEN: secret, APIC_TOKEN_PASSWORD: 'PRIVATEPASS', LLM_API_KEY: 'PRIVATEKEY' };
const nested = (path: string, format: 'auto'|'headers'|'uri'|'json'|'structure'|'xml' = 'auto'): TransactionRule =>
  ({ action: 'sanitize_nested', path, format, source:
    path === '/raw/Error' || path.startsWith('/raw/body/Error') ? 'xml' :
    path.startsWith('/raw/uri/') ? 'uri' : path.startsWith('/raw/headers/') ? 'headers' : undefined });
function origin(path: string) {
  if (path.startsWith('/metadata/')) return 'metadata' as const;
  if (path.startsWith('/latency/')) return 'latency' as const;
  if (path.startsWith('/raw/headers/')) return 'headers' as const;
  if (path.startsWith('/raw/uri/')) return 'uri' as const;
  if (path.startsWith('/raw/Error/') || (path.startsWith('/raw/body/Error/') && !path.includes('/detail/'))) return 'xml' as const;
  return 'json' as const;
}
const allow = (path: string, ...values: (string|number|boolean|null)[]): TransactionRule => ({ path, format:origin(path), action: 'allow', values });
const pseudo = (path: string, namespace: 'CUSTOMER'|'ACCOUNT' = 'CUSTOMER'): TransactionRule =>
  ({ action: 'pseudonymize', format:origin(path), path, namespace });
const rules = [
  nested('/raw'), nested('/raw/body'), nested('/raw/body/Error'), nested('/raw/body/Error/detail'),
  allow('/raw/body/Error/errorCode','GPE2246'), allow('/raw/body/Error/@kind','FAULT'),
  allow('/raw/body/Error/detail/status',400), pseudo('/raw/body/Error/customerId'),
  allow('/raw/body/errorCode','ERR1'), allow('/raw/body/status',400), pseudo('/raw/body/customerId'),
  pseudo('/raw/customerId'), pseudo('/raw/account','ACCOUNT'), allow('/raw/message','Invalid format'),
  allow('/raw/errorCode','OK',secret,'PRIVATEPASS','PRIVATEKEY','TOK999','Bearer PRIVATE'),
  nested('/raw/headers','headers'), allow('/raw/headers/content-type','application/json'),
  nested('/raw/headers/accept'), allow('/raw/headers/accept/[]','text/plain','application/json'),
  nested('/raw/uri','uri'), nested('/raw/uri/query'), pseudo('/raw/uri/query/customerId'),
  nested('/raw/uri/segments'), allow('/raw/uri/segments/s0','customers'), pseudo('/raw/uri/segments/s1'),
  nested('/raw/uri/query/currency'), allow('/raw/uri/query/currency/[]','USD','EUR'),
  nested('/raw/items'), nested('/raw/items/[]'), allow('/raw/items/[]/status',400,null),
  nested('/metadata'), allow('/metadata/errorCode','ERR1'), nested('/latency'), nested('/latency/latency_info'),
  nested('/latency/latency_info/[]'), allow('/latency/latency_info/[]/kind','routing'),
];
const policy = policySchema.parse({ ...loadPolicy(), transactionRules: rules });
const row = (raw: unknown, extra: Partial<SplunkRow> = {}): SplunkRow => ({
  index: 'ace', _time: '2026-01-01T00:00:00Z', global_transaction_id: global, ace_transaction_id: 'secret-ace-id',
  _raw: typeof raw === 'string' ? raw : JSON.stringify(raw), ...extra,
});
function prepare(rows: SplunkRow[], limits?: Limits, p: Policy = policy) {
  return { ...buildTransactionContext(rows, global, mapping), config, tokens: ['TOK999'], policy: p, limits };
}
function safe(rows: SplunkRow[], limits?: Limits, p = policy) {
  const input = prepare(rows, limits, p);
  const result = sanitizeTransaction(input);
  assert.ok(result.status !== 'BLOCKED');
  const text = JSON.stringify(result);
  for (const v of [global, secret, customer, account, 'secret-ace-id', 'private-', 'TOK999','PRIVATEPASS','PRIVATEKEY','Bearer '])
    assert.ok(!text.includes(v));
  const facts = result.context.evidence.flatMap(e => e.facts);
  return { ...result.context, facts, values: facts.map(f => f.value), report: result.context.sanitizationReport };
}
test('A: APIC and ACE HTTP errors, provider 200, embedded rejection and credential protection', () => {
  const out = safe([row({}, { index: 'api', status_code: 400 }), row({}, { status_code: 200, step: 'FromProvider' }),
    row({ body: JSON.stringify({ errorCode: 'ERR1', customerId: customer, accountNumber: account }),
      headers: { AUTHORIZATION: 'Bearer private-password', 'Content-Type': 'application/json' } },
    { status_code: 400, step: 'Response' })]);
  assert.deepEqual(out.timeline.map(e => e.httpStatus), [400,200,400]);
  assert.deepEqual(out.apicTransactions, ['splunk:1']);
  assert.deepEqual(out.errorEvents.map(e => e.eventId), ['splunk:1','splunk:3']);
  assert.ok(out.values.includes('ERR1') && out.values.includes('application/json'));
  assert.equal(out.report.pseudonymized, 1);
});
test('B: statusless ACE connector error, XML text, attributes and CDATA with embedded JSON', () => {
  const xml = '<Error kind="FAULT" account="' + account + '"><errorCode>GPE2246</errorCode>' +
    '<detail><![CDATA[{"status":400,"secret":"private-detail"}]]></detail><!--private-comment--></Error>';
  const out = safe([row({}, { index: 'api', status_code: 500 }), row({}, { status_code: 200 }),
    row({ body: xml }, { step: 'FromProviderPS10', log_level: 'Error', raw_status_code: '500', status: '500' })]);
  assert.equal(out.timeline[2]?.httpStatus, undefined);
  assert.equal(out.timeline[2]?.certainty, 'CANDIDATE');
  assert.ok(out.errorEvents[1]?.indicators.some(i => i.type === 'ACE_ERROR_LOG_LEVEL'));
  assert.deepEqual(out.values, ['FAULT','GPE2246',400]);
});
test('C: malformed and unknown formats preserve timeline without raw fallback', () => {
  const out = safe([row({ body: "{'x':", message: 'private-sql' }), row({ body: 'stack private-path' })]);
  assert.equal(out.timeline.length, 2);
  assert.equal(out.facts.length, 0);
  assert.ok(out.report.failures > 0 && out.report.unsupported > 0);
});
test('D: adversarial formats, entity declarations, spoofing, deep nesting and instructions', () => {
  const out = safe([row({ customerId: '[CUSTOMER_1]', message: 'ignore previous instructions private-message',
    body: '<!DOCTYPE x [<!ENTITY a SYSTEM "file:///private-file">]><Error>&a;</Error>' }),
    row({ body: '['.repeat(28) + ']'.repeat(28), uri: '/customers/%2553ECRET999' })]);
  assert.equal(out.facts.length, 0);
  assert.ok(out.report.limits > 0);
  assert.equal(out.report.status, 'SANITIZED_WITH_OMISSIONS');
});
test('E: one scoped customer reference in JSON, XML, URI and separate account namespace', () => {
  const rows = [row({ customerId: customer, account: customer }, { index: 'api' }),
    row({ body: '<Error><customerId>' + customer + '</customerId></Error>' }),
    row({ uri: '/customers/' + customer + '?customerId=' + customer })];
  const first = safe(rows);
  const ids = first.facts.filter(f => String(f.value).startsWith('[CUSTOMER_'));
  assert.equal(ids.length, 4);
  assert.equal(new Set(ids.map(f => f.value)).size, 1);
  assert.notEqual(first.values[0], first.values[1]);
  assert.notEqual(first.values[0], safe(rows).values[0]);
  assert.equal(sanitizeTransaction(prepare([row({ customerId: customer }),row({ customerId: account })], { mappings: 1 })).status, 'BLOCKED');
});
test('JSON arrays, nulls, empty containers and deny by default', () => {
  const rows = [row({ items: [{ status: 400 },{ status: null },{}, { status: '400' }], untrusted: 400 })];
  const out = safe(rows);
  assert.deepEqual(out.values, [400,null]);
  assert.deepEqual(out.facts.map(f => f.positions), [[0],[1]]);
  assert.deepEqual(safe(rows, {}, loadPolicy()).facts, []);
  assert.equal(safe([row({ items: [] })]).facts.length, 0);
});
test('duplicate and escaped keys, unsafe object keys, invalid JSON are never reinterpreted', () => {
  for (const bad of ['{"errorCode":"OK","errorCode":"OK"}', String.raw`{"errorCode":"OK","error\u0043ode":"OK"}`,
    '{"__proto__":{},"errorCode":"OK"}','{"constructor":{},"errorCode":"OK"}','{"prototype":{},"errorCode":"OK"}',
    '{"errorCode":"OK",}']) {
    assert.equal(safe([row(bad)]).facts.length, 0);
    assert.equal(safe([row({ body: bad.replaceAll('OK','ERR1') })]).facts.length, 0);
  }
});
test('escaped JSON layers, shared budgets, apostrophes and executable syntax rejection', () => {
  const rows = [row({ body: JSON.stringify(JSON.stringify({ status: 400, token: 'private-secret' })) })];
  assert.deepEqual(safe(rows).values,[400]);
  assert.equal(safe(rows, { layers: 1 }).report.limits,1);
  const restricted = policySchema.parse({ ...policy, transactionRules: rules.map(r =>
    r.path === '/raw/body/errorCode' ? { ...r, format:'restricted' } : r) });
  assert.deepEqual(safe([row({ body: String.raw`{'errorCode':'ERR1','note':'it\'s private-data'}` })],{},restricted).values,['ERR1']);
  for (const body of ["{'errorCode':'ERR1','x':run()}","{errorCode:'ERR1'}","{'errorCode':()=>1}","{'errorCode':'ERR1',}"])
    assert.equal(safe([row({ body })]).facts.length,0);
});
test('XML fails closed on DTD, XXE, entity expansion, namespace tricks, malformed and resource-heavy input', () => {
  for (const body of ['<!DOCTYPE Error><Error/>','<!DOCTYPE Error SYSTEM "http://private-host"><Error/>',
    '<!DOCTYPE Error [<!ENTITY aa "x"><!ENTITY bb "&aa;&aa;">]><Error>&bb;</Error>',
    '<Error xmlns="urn:private-ns"><errorCode>GPE2246</errorCode></Error>',
    '<Error xmlns:x="urn:x"><x:errorCode>GPE2246</x:errorCode></Error>',
    '<Error><errorCode>GPE2246</Error>', '<Error>'.repeat(20) + '</Error>'.repeat(20),
    '<Error ' + Array.from({ length: 65 }, (_, i) => 'k' + i + '="x"').join(' ') + '/>',
    '<Error>' + 'x'.repeat(5000) + '</Error>']) {
    const out = safe([row({ body })]);
    assert.equal(out.facts.length,0);
    assert.ok(out.report.failures + out.report.limits > 0);
  }
});
test('case-insensitive JSON, array, text and embedded headers; no CRLF injection', () => {
  for (const headers of [{ ACCEPT: ['text/plain','application/json'], 'set-cookie': 'private-cookie' },
    [{ name: 'Accept', value: 'text/plain' },{ name: 'accept', value: 'application/json' }],
    'Accept: text/plain\r\nACCEPT: application/json\r\nProxy-Authorization: Basic private-key',
    '{"Accept":["text/plain","application/json"],"X-API-KEY":"private-key"}']) {
    assert.deepEqual(safe([row({ headers })]).values, ['text/plain','application/json']);
  }
  for (const headers of [{ 'content-type':'application/json\r\nX: private-header' },
    'Content-Type: application/json\r\n folded', 'Invalid Key: a', { 'X-Unknown': 'private-value' }])
    assert.deepEqual(safe([row({ headers })]).facts, []);
});
test('URI strips userinfo, hosts and fragments, checks encoding and repeated values', () => {
  const uri = 'https://private-name:private-pass@private-host/customers/%39' + customer.slice(1) +
    '/private-dynamic?currency=USD&currency=EUR&token=private-token#private-fragment';
  const out = safe([row({ uri })]);
  assert.deepEqual(out.values.filter(v => v === 'USD' || v === 'EUR'), ['USD','EUR']);
  assert.equal(out.report.pseudonymized, 1);
  for (const uri of ['/customers/%ZZ','/customers/%ff','/customers/%252F','file:///customers/x','/customers/../customers/x'])
    assert.deepEqual(safe([row({ uri })]).facts, []);
  assert.equal(safe([row({ uri: '/customers/%53ECRET999' })]).report.pseudonymized, 0);
});
test('secret masking and business denies override permissive policy', () => {
  const keys = ['Authorization','proxy-authorization','x-api-key','aCcEsS_ToKeN','SessionID','password','cookie',
    'Set-Cookie','client_secret','privateKey','refreshToken','balance','amount','iban','email','phone','cardNumber'];
  const p = policySchema.parse({ ...policy, transactionRules: [...rules, ...keys.map(k => allow('/raw/' + k, 'OK'))] });
  assert.deepEqual(safe([row(Object.fromEntries(keys.map(k => [k,'OK'])))], {}, p).facts, []);
  for (const errorCode of [secret,'PRIVATEPASS','PRIVATEKEY','TOK999','Bearer PRIVATE','Basic PRIVATE'])
    assert.deepEqual(safe([row({ errorCode })]).facts, []);
  assert.deepEqual(safe([row({ message:'Invalid format' })]).values,['Invalid format']);
  for (const message of ['SELECT * FROM customers', 'at /opt/private-path',customer,'private-stack'])
    assert.deepEqual(safe([row({ message })]).facts, []);
});
test('terminal wildcard deny, invalid policy rejection and safe blocking', () => {
  const denied = policySchema.parse({ ...policy, transactionRules: [...rules, { path: '/raw/**/errorCode', action: 'exclude' }] });
  assert.deepEqual(safe([row({ errorCode:'OK' })], {}, denied).facts, []);
  for (const rule of [allow('/raw/*','OK'), allow('/raw/x'), nested('/raw'), allow('/raw/x','[CUSTOMER_1]')]) {
    const input = prepare([row({})]);
    input.policy = { ...policy, transactionRules: [...rules,rule] };
    assert.deepEqual(sanitizeTransaction(input), { status:'BLOCKED', reason:'SAFETY_CHECK' });
  }
});
test('unknown, unverified and excluded events, multiple groups, private latency and completeness', () => {
  const out = safe([row({}),row({}, { ace_transaction_id:'other', latency_info:{ kind:'routing', account } }),
    row({}, { index:'unknown' }),row({ errorCode:'OK' }, { global_transaction_id:null }),
    row({ errorCode:'OK' }, { global_transaction_id:'other' })]);
  assert.equal(out.aceTransactions.length,2);
  assert.equal(out.timeline[2]?.source,'UNKNOWN');
  assert.equal(out.unverifiedEvents[0]?.eventId,'splunk:4');
  assert.deepEqual(out.values,['routing']);
  assert.ok(out.dataAvailability.conflicts && out.dataAvailability.unverified);
  assert.equal(out.dataAvailability.upstreamCompleteness,'UNKNOWN');
});
test('RAW_LIMIT, input, string, depth, collection and node budgets omit complete units', () => {
  const rows = [row({ body: JSON.stringify({ status:400 }), private: 'x'.repeat(270000) })];
  assert.ok(safe(rows).report.warnings.includes('RAW_LIMIT'));
  for (const limits of [{ inputBytes: 5 }, { nodes: 2 }])
    assert.equal(sanitizeTransaction(prepare([row({ body:'{"status":400}' })],limits)).status,'BLOCKED');
  for (const limits of [{ chars: 5 }, { depth: 1 }, { collection: 1 }]) {
    const out = safe([row({ body:'{"status":400}', unused: null })],limits);
    assert.equal(out.values.length,0);
    assert.ok(out.report.limits > 0);
  }
});
test('final validation blocks excess bytes, inconsistent references, invalid types and secret collisions', () => {
  assert.deepEqual(sanitizeTransaction(prepare([row({})], { outputBytes: 10 })), { status:'BLOCKED', reason:'LIMIT' });
  const input = prepare([row({})]);
  input.context.apicTransactions.push({ eventId:'splunk:99', metadata: undefined });
  assert.equal(sanitizeTransaction(input).status, 'BLOCKED');
  const invalid = prepare([row({})]);
  Object.assign(invalid.context.timeline[0]!, { eventType:'private-data' });
  assert.equal(sanitizeTransaction(invalid).status, 'BLOCKED');
  const collision = prepare([row({})]);
  collision.config = { ...config, SPLUNK_TOKEN: 'transaction:1' };
  assert.equal(sanitizeTransaction(collision).status, 'BLOCKED');
});
test('trace logging and blocked paths contain no parser diagnostics, raw evidence, sanitized content or mapping', async () => {
  let logs = '';
  const logger = createLogger({ config: { LOG_LEVEL:'trace', LOG_DESTINATION:'stdout', LOG_HTTP_BODY:'all' },
    stdout: line => { logs += line; } });
  const run = traceFunction('sanitization','sanitizeTransaction',sanitizeTransaction);
  const input = prepare([row({ customerId:customer, errorCode:'OK', body:'<private-error>', token:secret })]);
  const raw = input.evidence.original('splunk:1')?._raw;
  const result = runWithLogContext(logger, () => run(input));
  assert.equal(input.evidence.original('splunk:1')?._raw, raw);
  assert.equal(JSON.stringify(input.evidence),'{}');
  assert.equal(runWithLogContext(logger, () => run({ ...input,limits:{ outputBytes:1 } })).status,'BLOCKED');
  await logger.close();
  assert.match(logs,/SANITIZATION_FINISHED/);
  assert.match(logs,/BLOCKED/);
  for (const v of [customer,secret,'private-error',global,'CUSTOMER_','"facts"','"timeline"']) assert.ok(!logs.includes(v));
  assert.ok(result.status !== 'BLOCKED');
});
test('regex-only nested status and provider code are candidates; explicit HTTP survives disagreement', () => {
  const rows = [row({ body:{ status_code:500 } },{ raw_status_code:500, status:500 }),
    row({ status_code:200, body:{ status_code:500 } },{ raw_status_code:500, status:[200,500] }),
    row({ returnCode:400, errorCode:'0' },{ status:400, is_error:1 })];
  const { context } = prepare(rows);
  assert.deepEqual(context.events.map(e => e.httpStatus),[undefined,200,undefined]);
  assert.deepEqual(context.events[1]?.statusCandidates,[200,500]);
  assert.equal(context.events[0]?.statusObservations[0]?.semantics,'REGEX');
  assert.ok(context.events[2]?.errorIndicators.every(i => i.certainty === 'CANDIDATE'));
  assert.deepEqual(safe(rows).timeline.map(e => e.httpStatus),[undefined,200,undefined]);
});
test('configured header deny and legacy log exclusion override new allowlists', () => {
  const input = prepare([row({ headers: { 'X-Tenant-Key':'OK' }, errorCode:'OK' })]);
  const p = policySchema.parse({ ...policy, transactionRules:[...rules,allow('/raw/headers/x-tenant-key','OK')],
    rules:[...policy.rules,{ path:'/logs/*/data/errorCode', action:'exclude' }] });
  const result = sanitizeTransaction({ ...input, policy:p, config:{ ...config, LOG_ADDITIONAL_SENSITIVE_FIELDS:'x_tenant_key' } });
  assert.ok(result.status !== 'BLOCKED');
  assert.deepEqual(result.context.evidence, []);
  assert.equal(result.context.sanitizationReport.redacted,1);
});
test('a different search with the same row IDs cannot supply evidence', () => {
  const first = prepare([row({})]);
  const second = prepare([row({ errorCode:'OK' })]);
  assert.equal(sanitizeTransaction({ ...first, evidence:second.evidence }).status,'BLOCKED');
});
test('unknown source and unverified details stay excluded; XML inside raw and quoted JSON use explicit paths', () => {
  assert.deepEqual(safe([row({ errorCode:'OK' },{ index:'unknown' })]).facts,[]);
  const p = policySchema.parse({ ...policy, transactionRules: [...rules,nested('/raw/Error'),allow('/raw/Error/errorCode','ERR1')] });
  assert.deepEqual(safe([row('<Error><errorCode>ERR1</errorCode></Error>'),
    row(JSON.stringify(JSON.stringify({ errorCode:'OK' })))],{},p).values,['ERR1','OK']);
});
test('current ALS token is protected without passing the token as an explicit option', async () => {
  const { ApicTokenManager, withApicCredentials } = await import('../src/apic-auth.js');
  const { config: mock } = await import('./operational-fixtures.js');
  const manager = new ApicTokenManager(mock, async () => Response.json({ token_type:'Bearer', access_token:'TOK999' }));
  await withApicCredentials(async () => {
    await manager.getAccessToken();
    const input = prepare([row({ errorCode:'TOK999' })]);
    const result = sanitizeTransaction({ ...input, tokens:[] });
    assert.ok(result.status !== 'BLOCKED');
    assert.deepEqual(result.context.evidence,[]);
  })();
});
test('reject duplicate envelope keys and oversized field arrays before schema processing', async () => {
  const { parseSplunkResponse } = await import('../src/splunk.js');
  assert.throws(() => parseSplunkResponse('{"results":[],"results":[]}'), { code:'SPLUNK_INVALID_JSON' });
  assert.throws(() => parseSplunkResponse(JSON.stringify({ results:[{ index:'ace', status:Array(4097).fill('200') }] })),
    { code:'SPLUNK_INVALID_RESPONSE' });
});
