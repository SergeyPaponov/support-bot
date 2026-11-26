import { test } from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createLogger } from '../src/logger.js';
import { requestText, type Fetch } from '../src/http.js';
import { runWithLogContext } from '../src/observability/context.js';
import { isSensitiveField, MASKED, maskText, maskValue, safeUrl } from '../src/observability/masking.js';
import { ApicTokenManager } from '../src/apic-auth.js';
import { config } from './operational-fixtures.js';

function capture(settings: Parameters<typeof createLogger>[0] = {}) {
  const out: string[] = [], err: string[] = [];
  const logger = createLogger({ ...settings, config: { LOG_DESTINATION: 'stdout', ...settings.config },
    stdout: line => { out.push(line); }, stderr: line => { err.push(line); } });
  return { logger, out, err, records: () => out.map(line => JSON.parse(line)) };
}
const technical = { token_type: 'Bearer', token_count: 12, max_tokens: 2500, expires_in: 28800,
  authorization_status: 'denied', url: 'https://API.example:443/api/catalogs/dev/internal/apis/payments%3A1.0/document?limit=100&offset=0',
  hostname: 'API.example', errorCode: 'CUSTOM_UPSTREAM_ERROR', errorMessage: 'The API version does not exist',
  api_ref: 'payments:1.0', api_name: 'payments', account_status: 'open', customer_status: 'active', private_key_algorithm: 'RSA', length: 3 };

test('explicit sensitive names support naming variations without matching technical substrings', () => {
  const names = ['token', 'access_token', 'refresh-token', 'idToken', 'Authorization', 'PROXY_AUTHORIZATION',
    'user', 'UserName', 'PASSWORD', 'Client-Secret', 'api_key', 'cookie', 'Set-Cookie', 'privateKey', 'X-API-Key', 'X-Auth-Token', 'secret'];
  for (const key of names) {
    assert.equal(isSensitiveField(key), true, key);
    const masked = maskValue({ nested: [{ [key]: 'credential-canary', ...technical }] }) as any;
    assert.equal(masked.nested[0][key], MASKED);
    for (const [name, value] of Object.entries(technical)) assert.deepEqual(masked.nested[0][name], value, name);
  }
  for (const key of Object.keys(technical)) assert.equal(isSensitiveField(key), false, key);
  assert.equal(isSensitiveField('some_password_status'), false);
  assert.equal(isSensitiveField('tenant_code', ['tenantCode']), true);
  assert.equal(isSensitiveField('tenant_code_status', ['tenantCode']), false);
});

test('known credential values cannot rewrite URLs, technical enums, keys or code identifiers', () => {
  const input = { ...technical, tokenType: 'Bearer', name: 'Error', functionName: 'getAccessToken',
    message: 'Server rejected password=private-password; token count exceeded' };
  const result = maskValue(input, { secrets: ['https', 'API.example', 'api', 'dev', 'Bearer', 'Error', 'CUSTOM_UPSTREAM_ERROR'] }) as any;
  assert.equal(result.url, input.url); assert.equal(result.hostname, 'API.example');
  assert.equal(result.errorCode, 'CUSTOM_UPSTREAM_ERROR'); assert.equal(result.token_type, 'Bearer');
  assert.equal(result.tokenType, 'Bearer'); assert.equal(result.name, 'Error');
  assert.equal(result.message, 'Server rejected password=' + MASKED + '; token count exceeded');
  assert.deepEqual(Object.keys(result), Object.keys(input));
  assert.equal((maskValue({ errorCode: 'GB12345678901234567890', account_number: '1234567890' }) as any).errorCode, 'GB12345678901234567890');
});

test('URLs keep their complete raw spelling when they do not contain explicit sensitive values', () => {
  const urls = [
    'HTTPS://API.Example:443/api/catalogs/dev/internal/apis/payments%3a1.0/document?limit=100&offset=0&q=two%20words&token_type=Bearer#docs',
    'http://[::1]:8080/api/health?token_count=12&max_tokens=2500&authorization_status=missing',
    '/api/customers/customer-42/payments?from=2026-11-01T00%3a00%3a00Z&end=2026-11-15T00%3a00%3a00Z',
    '//example.com:443/path?a=&a=two+words', 'https://example.com:443',
  ];
  for (const url of urls) assert.equal(safeUrl(url, ['api', 'dev', 'example.com'], true), url);
});

test('URL userinfo and sensitive query/fragment fields are masked without losing host, path or safe parameters', () => {
  const input = 'https://user:private-password@[::1]:443/api/catalogs/dev/internal/apis/payments%3A1.0/document?' +
    'access%5Ftoken=private-token&token_type=Bearer&limit=100&offset=0&x=two%20words&x=two+words#id_token=private-id&section=docs';
  const result = safeUrl(input);
  assert.equal(result, 'https://' + MASKED + ':' + MASKED + '@[::1]:443/api/catalogs/dev/internal/apis/payments%3A1.0/document?' +
    'access%5Ftoken=' + MASKED + '&token_type=Bearer&limit=100&offset=0&x=two%20words&x=two+words#id_token=' + MASKED + '&section=docs');
});

test('invalid and relative URL text never becomes one masking placeholder', () => {
  for (const value of ['not-a-valid-URL?password=private-password&status=401', 'https://[bad-host/path?api_key=private-key&offset=10']) {
    const result = safeUrl(value);
    assert.notEqual(result, MASKED); assert.ok(result.startsWith(value.split('?')[0]!));
    assert.ok(!result.includes('private-')); assert.ok(result.includes(value.includes('status') ? 'status=401' : 'offset=10'));
  }
});

test('query JSON masks sensitive children and preserves its nonsensitive fields and other parameter encoding', () => {
  const payload = { token_type: 'Bearer', access_token: 'private-token', nested: { password: 'private-password', errorCode: 'APIC-401' } };
  const result = safeUrl('https://apic.example:9443/events?limit=100&payload=' + encodeURIComponent(JSON.stringify(payload)) + '&query=a%20b');
  assert.ok(result.startsWith('https://apic.example:9443/events?limit=100&payload=')); assert.ok(result.endsWith('&query=a%20b'));
  const parsed = JSON.parse(new URL(result).searchParams.get('payload')!);
  assert.equal(parsed.token_type, 'Bearer'); assert.equal(parsed.access_token, MASKED);
  assert.equal(parsed.nested.errorCode, 'APIC-401'); assert.equal(parsed.nested.password, MASKED);
});

test('plain-text messages retain diagnostic prose, URLs and nonsensitive credential metadata', () => {
  const basic = Buffer.from('private-user:private-password').toString('base64');
  const input = `TLS rejected https://user:private-password@APIC.example:9443/api/token?limit=10&api_key=private-key; ` +
    `Authorization: Bearer private-token, Basic ${basic}; token_type=Bearer token_count=3; password="private password"; authorization_status=denied`;
  const result = maskText(input);
  assert.ok(result.startsWith('TLS rejected https://' + MASKED + ':' + MASKED + '@APIC.example:9443/api/token?limit=10'));
  assert.ok(result.includes('token_type=Bearer token_count=3')); assert.ok(result.includes('authorization_status=denied'));
  for (const secret of ['private-password', 'private-key', 'private-token', 'private password', basic]) assert.ok(!result.includes(secret));
  assert.ok(maskText('timeout password="unterminated value\nstatus=504').startsWith('timeout password=' + MASKED + '\nstatus=504'));
});

test('field-level personal/banking protection remains while diagnostic counters and IDs stay visible', () => {
  const input = { customerId: 'private-customer', first_name: 'private-name', account_number: '1234567890',
    iban: 'GB82WEST12345698765432', cardNumber: '4111111111111111', CVV: '123', email: 'private@example.com',
    transaction_id: 'private-txn', ...technical, trace_sequence: '1234567890123456789' };
  const result = maskValue(input) as any;
  for (const key of ['customerId', 'first_name', 'account_number', 'iban', 'cardNumber', 'CVV', 'email', 'transaction_id']) assert.equal(result[key], MASKED);
  assert.equal(result.trace_sequence, input.trace_sequence); assert.equal(result.api_ref, 'payments:1.0');
  assert.equal(maskText('cardNumber=4111 1111 1111 1111; status=400'), 'cardNumber=' + MASKED + '; status=400');
});

test('unsafe siblings, cycles, unsupported values and inspection limits do not erase safe diagnostics', () => {
  let invoked = false;
  const input: any = { errorMessage: 'upstream failed', status: 502, nested: { ok: true, bad: 1n }, oversized: 'x'.repeat(524289) };
  Object.defineProperty(input, 'getter', { enumerable: true, get() { invoked = true; return 'private'; } }); input.self = input;
  const result = maskValue(input) as any;
  assert.equal(invoked, false); assert.equal(result.errorMessage, 'upstream failed'); assert.equal(result.status, 502); assert.equal(result.nested.ok, true);
  assert.equal(result.nested.bad.omittedReason, 'unsupported-value'); assert.equal(result.getter.omittedReason, 'unsafe-accessor');
  assert.equal(result.self.omittedReason, 'circular-reference'); assert.equal(result.oversized.omittedReason, 'string-inspection-budget');
});

test('error serialization keeps original unknown codes, full messages, causes, frames and transport properties', async () => {
  const f = capture();
  const root = Object.assign(new Error('getaddrinfo ENOTFOUND APIC.example username=private-user'), { code: 'ENOTFOUND', errno: -3008, hostname: 'APIC.example' });
  const error = Object.assign(new Error('connect timeout https://APIC.example:9443/api/catalogs/dev/internal/apis/payments?limit=100&token=private-token', { cause: root }),
    { code: 'UND_ERR_CONNECT_TIMEOUT', errno: -111, syscall: 'connect', address: '127.0.0.1', port: 9443 });
  error.stack = error.message + '\n' + Array.from({ length: 18 }, (_, n) => `    at externalFn${n} (/opt/node_modules/client/request.js:${n + 1}:5)`).join('\n');
  try {
    runWithLogContext(f.logger, () => f.logger.emit('error', 'DIAGNOSTIC', { error })); await f.logger.flush();
    const record = f.records()[0];
    assert.equal(record.errorCode, 'UND_ERR_CONNECT_TIMEOUT'); assert.ok(record.errorMessage.startsWith('connect timeout https://APIC.example:9443/'));
    assert.ok(record.stack.includes('externalFn17')); assert.ok(record.stack.includes('/opt/node_modules/client/request.js:18:5'));
    assert.equal(record.cause.code, 'ENOTFOUND'); assert.equal(record.cause.errno, -3008); assert.equal(record.cause.hostname, 'APIC.example');
    assert.equal(record.errorDetails.errno, -111); assert.equal(record.errorDetails.syscall, 'connect');
    assert.equal(record.errorDetails.address, '127.0.0.1'); assert.equal(record.errorDetails.port, 9443);
    assert.ok(!f.out.join('').includes('private-user')); assert.ok(!f.out.join('').includes('private-token'));
    assert.ok(root.message.includes('private-user')); assert.ok(error.stack.includes('private-token'), 'application errors are not mutated');
  } finally { await f.logger.close(); }
});

test('aggregate errors and direct diagnostic fields preserve their values; stack flag still controls exception stacks', async () => {
  const f = capture({ config: { LOG_INCLUDE_STACK: false } });
  try {
    f.logger.emit('error', 'DIAGNOSTIC', { error: new AggregateError([new Error('inner'), Object.assign(new Error('second'), { code: 'NEW_TLS_CODE' })], 'aggregate', { cause: new Error('root') }) });
    f.logger.emit('error', 'DIAGNOSTIC', { errorCode: 'ORIGINAL_UNLISTED_CODE', errorMessage: 'APIC returned catalog not found', stack: 'direct trace' });
    f.logger.emit('error', 'DIAGNOSTIC', { url: technical.url, status: 502, error: new Proxy({}, { ownKeys() { throw new Error('unsafe proxy'); } }) });
    await f.logger.flush(); const [aggregate, direct, unreadable] = f.records();
    assert.equal(aggregate.errorMessage, 'aggregate'); assert.equal(aggregate.errors[0].message, 'inner'); assert.equal(aggregate.errors[1].code, 'NEW_TLS_CODE');
    assert.equal(aggregate.stack, undefined); assert.equal(aggregate.errors[0].stack, undefined); assert.equal(aggregate.cause.stack, undefined);
    assert.equal(direct.errorCode, 'ORIGINAL_UNLISTED_CODE'); assert.equal(direct.errorMessage, 'APIC returned catalog not found'); assert.equal(direct.stack, undefined);
    assert.equal(unreadable.status, 502); assert.equal(unreadable.url, technical.url); assert.equal(unreadable.errorDetails.omittedReason, 'uninspectable-error');
  } finally { await f.logger.close(); }
});

test('HTTP status/body diagnostics remain original and bodies are consumed only once', async () => {
  const f = capture();
  const body = { ...technical, nested: { password: 'private-password', message: 'Gateway certificate expired', token_type: 'Bearer' } };
  const original = JSON.stringify(body); let pulls = 0;
  try {
    await runWithLogContext(f.logger, async () => {
      const fetcher: Fetch = async () => new Response(new ReadableStream({ start(controller) { pulls++; controller.enqueue(Buffer.from(original)); controller.close(); } }),
        { status: 503, headers: { 'content-type': 'application/octet-stream' } }); // Some upstreams mislabel JSON downloads.
      await assert.rejects(() => requestText(fetcher, 'Management', technical.url, {}, 100), { code: 'UPSTREAM_HTTP_ERROR', status: 502 });
    });
    await f.logger.flush(); const records = f.records();
    assert.equal(records.find(r => r.event === 'HTTP_RESPONSE_IN').status, 503);
    const response = records.find(r => r.event === 'HTTP_RESPONSE_BODY_IN');
    assert.equal(response.status, 503); assert.equal(response.url, technical.url); assert.equal(response.body.errorMessage, body.errorMessage);
    assert.equal(response.body.token_type, 'Bearer'); assert.equal(response.body.nested.message, 'Gateway certificate expired'); assert.equal(response.body.nested.password, MASKED);
    assert.equal(pulls, 1); assert.equal(JSON.stringify(body), original);
  } finally { await f.logger.close(); }
});

test('plain-text, HTML, YAML and form error bodies remain readable with targeted masking', async () => {
  const f = capture();
  const examples = [
    ['text/plain', 'Connection to APIC failed; username=private-user; password=private-password; token_count=2', 'Connection to APIC failed'],
    ['text/html', '<h1>Gateway failed</h1><error><password>private-password</password><status>502</status></error>', '<h1>Gateway failed</h1>'],
    ['application/yaml', 'errorMessage: gateway failed\npassword: |\n  private-password\n  https://private-secret.example\nstatus: 502\n', 'status: 502'],
    ['application/x-www-form-urlencoded', 'errorMessage=Gateway%20failed&token_type=Bearer&access_token=private-token&count=2', 'errorMessage=Gateway%20failed'],
  ];
  try {
    for (const [contentType, text, retained] of examples) {
      await runWithLogContext(f.logger, async () => {
        await assert.rejects(() => requestText(async () => new Response(text, { status: 502, headers: { 'content-type': contentType! } }),
          'upstream', 'https://APIC.example:9443/path?limit=100', {}, 100));
      });
      await f.logger.flush();
      const record = f.records().filter(r => r.event === 'HTTP_RESPONSE_BODY_IN').at(-1);
      assert.ok(record.body.includes(retained)); assert.ok(!record.body.includes('private-'), contentType);
    }
  } finally { await f.logger.close(); }
});

test('wrapped transport exceptions retain their original causes without logging HTTP request bodies', async () => {
  const f = capture();
  const original = Object.assign(new TypeError('fetch failed', { cause: Object.assign(new Error('TLS peer certificate expired'), { code: 'CERT_HAS_EXPIRED' }) }),
    { request: { method: 'POST', url: technical.url, body: 'private-LLM-prompt', headers: { authorization: 'Bearer private-token' } },
      response: { status: 502, data: { errorMessage: 'Original upstream reason', token_type: 'Bearer', password: 'private-password', address: '127.0.0.1' } } });
  try {
    await runWithLogContext(f.logger, async () => {
      await assert.rejects(() => requestText(async () => { throw original; }, 'LLM', technical.url, {}, 100),
        error => error instanceof Error && error.cause === original);
    });
    await f.logger.flush();
    const record = f.records().find(r => r.event === 'HTTP_UPSTREAM_ERROR');
    assert.equal(record.errorMessage, 'fetch failed'); assert.equal(record.errorCode, 'CERT_HAS_EXPIRED'); assert.equal(record.cause.code, 'CERT_HAS_EXPIRED');
    assert.equal(record.cause.message, 'TLS peer certificate expired'); assert.equal(record.errorDetails.request.url, technical.url);
    assert.equal(record.errorDetails.request.body.omittedReason, 'request-body');
    assert.equal(record.errorDetails.response.data.errorMessage, 'Original upstream reason');
    assert.equal(record.errorDetails.response.data.password, MASKED); assert.equal(record.errorDetails.response.data.address, MASKED); assert.equal(record.errorDetails.response.status, 502);
    assert.ok(!f.out.join('').includes('private-LLM-prompt'));
  } finally { await f.logger.close(); }
});

test('authentication bodies remain excluded from responses, exception properties and messages at TRACE', async () => {
  const f = capture({ config: { LOG_LEVEL: 'trace', LOG_HTTP_BODY: 'all' } });
  const original = Object.assign(new Error('auth TLS failed; body={"marker":"private-auth-message","password":"private-pass"}; peer=APIC.example'),
    { code: 'ORIGINAL_AUTH_TLS_CODE', request: { body: { marker: 'private-auth-request', username: config.APIC_TOKEN_USERNAME } },
      response: { status: 401, data: { marker: 'private-auth-response', access_token: 'private-access' } } });
  const manager = new ApicTokenManager(config, async () => { throw original; });
  try {
    await runWithLogContext(f.logger, async () => { await assert.rejects(() => manager.getAccessToken(), { code: 'APIC_AUTHENTICATION_FAILED', status: 502 }); });
    await f.logger.flush(); const text = f.out.join('');
    for (const canary of ['private-auth-message', 'private-pass', 'private-auth-request', 'private-auth-response', 'private-access']) assert.ok(!text.includes(canary), canary);
    const record = f.records().find(r => r.event === 'HTTP_UPSTREAM_ERROR');
    assert.equal(record.errorCode, 'ORIGINAL_AUTH_TLS_CODE'); assert.ok(record.errorMessage.includes('auth TLS failed'));
    assert.ok(record.errorMessage.includes('peer=APIC.example')); assert.ok(record.errorMessage.includes('omitted:authentication-body'));
    assert.equal(record.errorDetails.response.status, 401); assert.equal(record.errorDetails.response.data.omittedReason, 'authentication-body');
    assert.ok(!f.records().some(r => r.event === 'HTTP_RESPONSE_BODY_IN'));
  } finally { await f.logger.close(); }
});

test('stdout and rotating files receive identical targeted diagnostics', async () => {
  const dir = await fs.mkdtemp(join(tmpdir(), 'support-targeted-masking-'));
  const f = capture({ config: { LOG_DESTINATION: 'both', LOG_DIR: dir } });
  try {
    f.logger.emit('error', 'DIAGNOSTIC', { ...technical, nested: { api_key: 'private-key', token_type: 'Bearer' },
      error: Object.assign(new Error('Original certificate failure username=private-user'), { code: 'ORIGINAL_TLS_CODE' }) });
    await f.logger.close(); const file = await fs.readFile(join(dir, 'support-bot.log'), 'utf8');
    assert.equal(file, f.out.join('')); const record = JSON.parse(file);
    assert.equal(record.url, technical.url); assert.equal(record.errorCode, 'ORIGINAL_TLS_CODE');
    assert.equal(record.nested.token_type, 'Bearer'); assert.equal(record.nested.api_key, MASKED);
    assert.ok(record.errorMessage.includes('Original certificate failure')); assert.ok(!file.includes('private-user'));
  } finally { await f.logger.close(); await fs.rm(dir, { recursive: true, force: true }); }
});
