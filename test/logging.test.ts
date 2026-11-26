import { test } from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createLogger } from '../src/logger.js';
import { readLoggingConfig } from '../src/observability/config.js';
import { boundedBody, MASKED, maskValue, safeUrl } from '../src/observability/masking.js';
import { createLogContext, getLogContext, runWithLogContext, setDefaultLogger, setTransactionContext } from '../src/observability/context.js';
import { traceFunction } from '../src/observability/tracing.js';
import { RotatingFileWriter } from '../src/observability/transport.js';
import type { LoggingConfig } from '../src/observability/config.js';
import { ServiceError } from '../src/contracts.js';

function memory(config: Partial<LoggingConfig> = {}) {
  const out: string[] = [], err: string[] = [];
  const logger = createLogger({ config: { LOG_DESTINATION: 'stdout', ...config },
    stdout: line => { out.push(line); }, stderr: line => { err.push(line); } });
  return { logger, out, err, records: () => out.map(line => JSON.parse(line)) };
}
async function managed(dir: string) {
  const names = (await fs.readdir(dir)).filter(n => /^support-bot\.log(?:\.[1-4])?$/.test(n));
  return Promise.all(names.map(async name => ({ name, data: await fs.readFile(join(dir, name), 'utf8'), bytes: (await fs.stat(join(dir, name))).size })));
}

test('logging defaults and startup validation cannot disable mandatory caps or accept unsafe paths', () => {
  const defaults = readLoggingConfig();
  assert.equal(defaults.LOG_LEVEL, 'debug'); assert.equal(defaults.LOG_DESTINATION, 'both');
  assert.equal(defaults.LOG_MAX_FILE_SIZE_BYTES, 5242880); assert.equal(defaults.LOG_MAX_FILES, 5);
  assert.equal(defaults.LLM_MAX_RESPONSE_BYTES, 2097152);
  for (const config of [{ LOG_LEVEL: 'verbose' }, { LOG_DESTINATION: 'remote' }, { LOG_MAX_FILES: 0 }, { LOG_MAX_FILES: 6 },
    { LOG_MAX_FILE_SIZE_BYTES: -1 }, { LOG_MAX_FILE_SIZE_BYTES: 5242881 }, { LOG_HTTP_BODY_MAX_BYTES: -1 },
    { LOG_FILE_NAME: '../secret' }, { LOG_FILE_NAME: 'sub/file.log' }, { LOG_FILE_NAME: 'C:\\secret' }, { LOG_FILE_NAME: 'CON.log' },
    { LOG_FUNCTION_TRACE: 'yes' }, { LOG_INCLUDE_STACK: 'maybe' }, { LLM_MAX_RESPONSE_BYTES: 0 }, { LLM_MAX_RESPONSE_BYTES: 2097153 }]) {
    assert.throws(() => readLoggingConfig(config));
  }
  assert.equal(readLoggingConfig({ LOG_FUNCTION_TRACE: 'false' }).LOG_FUNCTION_TRACE, false);
});

test('Pino filters standard levels while keeping valid JSONL', async () => {
  const f = memory({ LOG_LEVEL: 'warn' });
  try {
    for (const level of ['trace', 'debug', 'info', 'warn', 'error', 'fatal'] as const) f.logger.emit(level, 'DIAGNOSTIC', { n: 1 });
    f.logger.emit('warn', 'DIAGNOSTIC', { level: 'fatal' });
    await f.logger.flush();
    assert.deepEqual(f.records().map(r => r.level), ['warn', 'error', 'fatal', 'warn']);
    assert.ok(f.out.every(line => line.endsWith('\n')));
    assert.ok(f.out.every(line => (line.match(/"level":/g) ?? []).length === 1));
  } finally { await f.logger.close(); }
});

test('masking protects nested banking/OAuth/header fields and embedded JSON without mutation', () => {
  const input = { Authorization: 'Bearer sensitive-auth', 'Proxy-Authorization': 'Basic sensitive-proxy', headers: { 'Set-Cookie': 'secret-cookie' },
    results: [{ access_token: 'secret-access', refreshToken: 'secret-refresh', 'id-token': 'secret-id', client_secret: 'secret-client',
      apiKey: 'secret-key', private_key: 'secret-private', sessionId: 'secret-session', password: 'secret-password',
      customerId: 'secret-customer', first_name: 'secret-first', iban: 'GB82WEST12345698765432', cardNumber: '4111111111111111', cvv: '123' }],
    metadata: { tenantCode: 'secret-extra', status: 200 }, message: 'access_token=secret-access Bearer sensitive-auth user@example.com',
    json: JSON.stringify({ ClientSecret: 'embedded-secret', allowed: 42 }), allowed: 'visible' };
  const before = structuredClone(input);
  const result = maskValue(input, { additionalFields: ['tenant_code'] }) as any;
  assert.equal(result.allowed, 'visible'); assert.equal(result.metadata.status, 200); assert.equal(result.metadata.tenantCode, MASKED);
  assert.equal(JSON.parse(result.json).ClientSecret, MASKED); assert.equal(JSON.parse(result.json).allowed, 42);
  const serialized = JSON.stringify(result);
  for (const raw of ['sensitive-auth', 'sensitive-proxy', 'secret-cookie', 'secret-access', 'secret-refresh', 'secret-id', 'secret-client',
    'secret-key', 'secret-private', 'secret-session', 'secret-password', 'secret-customer', 'secret-first', 'GB82WEST12345698765432',
    '4111111111111111', 'secret-extra', 'embedded-secret', 'user@example.com']) assert.ok(!serialized.includes(raw), raw);
  assert.deepEqual(input, before);
  const embeddedText = maskValue({ message: 'Upstream: {"client_secret":"private-quoted-secret","password":"private-escaped\\\"value","ok":true}' });
  assert.ok(!JSON.stringify(embeddedText).includes('private-'));
  assert.ok(JSON.stringify(embeddedText).includes('ok'));
  assert.equal(maskValue('word.'.repeat(20000)), 'word.'.repeat(20000));
});

test('URL credentials, sensitive query values and embedded JSON queries are masked', () => {
  const url = safeUrl('https://user:private-pass@example.com/path?access_token=private-token&limit=100&extra=' +
    encodeURIComponent(JSON.stringify({ password: 'embedded-password', count: 2 })) + '&tenant_code=private-tenant', [], false, ['tenantCode']);
  for (const raw of ['private-pass', 'private-token', 'embedded-password', 'private-tenant']) assert.ok(!url.includes(raw));
  assert.ok(url.includes('limit=100'));
  const json = JSON.parse(new URL(url).searchParams.get('extra')!);
  assert.equal(json.password, MASKED); assert.equal(json.count, 2);
});

test('unsafe payload parts are omitted locally without invoking getters/toJSON or losing safe siblings', async () => {
  let invoked = false;
  const getter = Object.defineProperty({}, 'value', { enumerable: true, get() { invoked = true; return 'private'; } });
  const cycle: any = {}; cycle.self = cycle;
  const toJson = { toJSON() { invoked = true; return 'private'; } };
  assert.equal((maskValue(getter) as any).value.omittedReason, 'unsafe-accessor');
  assert.equal((maskValue(cycle) as any).self.omittedReason, 'circular-reference');
  assert.equal((maskValue(toJson) as any).toJSON.omittedReason, 'unsupported-value');
  assert.equal((maskValue(Buffer.from('private')) as any).omittedReason, 'binary-content');
  assert.equal((maskValue({ ok: 42, bad: 1n }) as any).bad.omittedReason, 'unsupported-value');
  assert.equal((maskValue({ ok: 42, bad: 1n }) as any).ok, 42);
  const date = new Date('2026-11-26T00:00:00Z'); assert.equal(maskValue(date), date.toISOString());
  assert.equal(invoked, false);
  const f = memory();
  try {
    f.logger.emit('info', 'DIAGNOSTIC', getter);
    f.logger.emit('error', 'DIAGNOSTIC', { errorMessage: 'private-untrusted-message', stack: 'private-untrusted-stack', errorCode: 'INTERNAL_ERROR' });
    await f.logger.flush();
    assert.equal(invoked, false);
    assert.equal(f.err.length, 0);
    assert.equal(f.records()[0].value.omittedReason, 'unsafe-accessor');
    assert.equal(f.records()[1].errorMessage, 'private-untrusted-message');
    assert.equal(f.records()[1].stack, 'private-untrusted-stack');
  } finally { await f.logger.close(); }
});

test('body bounds measure masked serialized UTF-8, never split characters or produce invalid JSONL', async () => {
  const maskedSmall = boundedBody({ access_token: 'x'.repeat(10000), status: 200 }, 100);
  assert.equal(maskedSmall.truncated, false); assert.equal((maskedSmall.body as any).access_token, MASKED);
  const f = memory({ LOG_HTTP_BODY_MAX_BYTES: 150 });
  try {
    const body = f.logger.prepareBody({ note: 'é😀'.repeat(200), password: 'not-for-logs' });
    f.logger.writeBody('HTTP_RESPONSE_BODY_IN', { status: 200 }, body);
    await f.logger.flush();
    const record = f.records().find(r => r.event === 'HTTP_RESPONSE_BODY_IN');
    assert.equal(record.truncated, true); assert.ok(record.originalBytes > 150);
    assert.ok(record.loggedBytes <= 150); assert.equal(record.loggedBytes, Buffer.byteLength(JSON.stringify(record.body)));
    assert.ok(!record.body.includes('\uFFFD')); assert.ok(!f.out.join('').includes('not-for-logs'));
    assert.ok(f.records().some(r => r.event === 'HTTP_BODY_TRUNCATED'));
  } finally { await f.logger.close(); }
});

for (const destination of ['stdout', 'file', 'both'] as const) test(`destination ${destination}: masked records reach exactly the configured outputs`, async () => {
  const dir = await fs.mkdtemp(join(tmpdir(), 'support-log-destination-'));
  const f = memory({ LOG_DESTINATION: destination, LOG_DIR: dir });
  try {
    f.logger.emit('info', 'DIAGNOSTIC', { password: 'sensitive-value', allowed: 42 });
    await f.logger.close();
    const files = await managed(dir);
    assert.equal(files.length, destination === 'stdout' ? 0 : 1);
    assert.equal(f.out.length, destination === 'file' ? 0 : 1);
    const lines = files.map(file => file.data).join('') || f.out.join('');
    assert.ok(lines.includes(MASKED)); assert.ok(!lines.includes('sensitive-value'));
    if (destination === 'both') assert.equal(files[0]?.data, f.out.join(''));
  } finally { await f.logger.close(); await fs.rm(dir, { recursive: true, force: true }); }
});

test('strict rotation: pre-write byte cap, count/total cap, newest retention, concurrent writes and unrelated-file preservation', async () => {
  const dir = await fs.mkdtemp(join(tmpdir(), 'support-log-rotate-'));
  const f = memory({ LOG_DESTINATION: 'both', LOG_DIR: dir, LOG_MAX_FILE_SIZE_BYTES: 1024, LOG_MAX_FILES: 3 });
  await fs.writeFile(join(dir, 'unrelated.txt'), 'keep');
  try {
    await Promise.all(Array.from({ length: 100 }, async (_, n) => { f.logger.emit('info', 'DIAGNOSTIC', { n, padding: 'x'.repeat(250) }); }));
    await f.logger.close();
    const files = await managed(dir); assert.ok(files.length <= 3);
    assert.ok(files.every(file => file.bytes <= 1024)); assert.ok(files.reduce((n, file) => n + file.bytes, 0) <= 3072);
    const records = files.flatMap(file => file.data.trim().split('\n').map(line => JSON.parse(line)));
    assert.equal(Math.max(...records.map(r => r.n)), 99); assert.ok(Math.min(...records.map(r => r.n)) > 0);
    assert.equal(await fs.readFile(join(dir, 'unrelated.txt'), 'utf8'), 'keep');
    const again = memory({ LOG_DESTINATION: 'file', LOG_DIR: dir, LOG_MAX_FILE_SIZE_BYTES: 512, LOG_MAX_FILES: 2 });
    again.logger.emit('info', 'DIAGNOSTIC', { n: 100 }); await again.logger.close();
    const restarted = await managed(dir); assert.ok(restarted.length <= 2); assert.ok(restarted.every(file => file.bytes <= 512));
    assert.ok(restarted.some(file => file.data.includes('"n":100')));
  } finally { await f.logger.close(); await fs.rm(dir, { recursive: true, force: true }); }
});

test('oversized log records are replaced with bounded JSONL before reaching either destination', async () => {
  const dir = await fs.mkdtemp(join(tmpdir(), 'support-log-record-'));
  const f = memory({ LOG_DESTINATION: 'both', LOG_DIR: dir, LOG_MAX_FILE_SIZE_BYTES: 512 });
  try {
    f.logger.emit('info', 'DIAGNOSTIC', { huge: 'x'.repeat(10000) }); await f.logger.close();
    const files = await managed(dir); assert.ok(files.every(file => file.bytes <= 512));
    assert.equal(JSON.parse(files[0]!.data).event, 'LOG_RECORD_TRUNCATED'); assert.equal(files[0]?.data, f.out.join(''));
  } finally { await f.logger.close(); await fs.rm(dir, { recursive: true, force: true }); }
});

test('restart repairs a partial JSONL tail before appending', async () => {
  const dir = await fs.mkdtemp(join(tmpdir(), 'support-log-tail-'));
  await fs.writeFile(join(dir, 'support-bot.log'), '{"old":true}\n{"interrupted":');
  const f = memory({ LOG_DESTINATION: 'file', LOG_DIR: dir });
  try {
    f.logger.emit('info', 'DIAGNOSTIC', { n: 1 }); await f.logger.close();
    const file = (await managed(dir))[0]!;
    const records = file.data.trim().split('\n').map(line => JSON.parse(line));
    assert.equal(records[0].old, true); assert.equal(records[1].n, 1);
  } finally { await f.logger.close(); await fs.rm(dir, { recursive: true, force: true }); }
});

test('unavailable log directory and ENOSPC degrade safely without interrupting callers', async () => {
  const dir = await fs.mkdtemp(join(tmpdir(), 'support-log-failure-'));
  await fs.writeFile(join(dir, 'not-a-dir'), 'keep');
  const f = memory({ LOG_DESTINATION: 'file', LOG_DIR: join(dir, 'not-a-dir') });
  try {
    assert.doesNotThrow(() => f.logger.emit('info', 'DIAGNOSTIC', { password: 'private' })); await f.logger.close();
    assert.ok(f.err.some(line => JSON.parse(line).errorCode === 'FILE_WRITE_FAILED'));
    assert.ok(f.out.length > 0); assert.ok(![...f.out, ...f.err].join('').includes('private'));
    class FullDisk extends RotatingFileWriter {
      override async write() { throw Object.assign(new Error('sensitive disk path'), { code: 'ENOSPC' }); }
    }
    const out: string[] = [], err: string[] = [];
    const config = readLoggingConfig({ LOG_DESTINATION: 'both', LOG_DIR: dir });
    const logger = createLogger({ config, fileWriter: new FullDisk(config), stdout: l => { out.push(l); }, stderr: l => { err.push(l); } });
    logger.emit('info', 'DIAGNOSTIC', { n: 1 }); logger.emit('info', 'DIAGNOSTIC', { n: 2 }); await logger.close();
    assert.equal(out.length, 2); assert.equal(err.length, 1); assert.ok(!err.join('').includes('sensitive disk path'));
  } finally { await f.logger.close(); await fs.rm(dir, { recursive: true, force: true }); }
});

test('bounded logging queue drops safely under backpressure and close has a deadline', async () => {
  let release!: () => void; let first = true;
  const errors: string[] = [];
  const logger = createLogger({ config: { LOG_DESTINATION: 'stdout' }, stderr: l => { errors.push(l); },
    stdout: () => { if (first) { first = false; return new Promise<void>(resolve => { release = resolve; }); } } });
  for (let i = 0; i < 2000; i++) logger.emit('info', 'DIAGNOSTIC', { padding: 'x'.repeat(1000), password: 'never-emit-this' });
  assert.ok(logger.dropped > 0);
  await logger.close(10);
  assert.ok(errors.some(line => JSON.parse(line).errorCode === 'LOG_QUEUE_FULL'));
  assert.ok(errors.some(line => JSON.parse(line).errorCode === 'LOGGER_FLUSH_TIMEOUT'));
  assert.ok(!errors.join('').includes('never-emit-this'));
  release(); await logger.flush();
});

test('tracing preserves synchronous return values/this and nested spans; async context survives parallel work', async () => {
  const f = memory();
  try {
    const child = traceFunction('test', 'child', function(this: { n: number }, x: number) { return this.n + x; });
    const parent = traceFunction('test', 'parent', function(this: { n: number }, x: number) { return child.call(this, x); });
    const result = runWithLogContext(f.logger, () => parent.call({ n: 3 }, 4)); assert.equal(result, 7);
    const ids = await Promise.all(['transaction-one', 'transaction-two'].map(id => runWithLogContext(f.logger, async () => {
      setTransactionContext(id); const requestId = getLogContext()!.requestId;
      const parallel = traceFunction('test', 'parallel', async function() { await Promise.resolve(); return getLogContext()!.requestId; });
      assert.deepEqual(await Promise.all([parallel(), parallel()]), [requestId, requestId]); return requestId;
    })));
    assert.notEqual(ids[0], ids[1]); assert.equal(getLogContext(), undefined);
    await f.logger.flush();
    const records = f.records(), parentEntry = records.find(r => r.event === 'FUNCTION_ENTER' && r.functionName === 'parent');
    const childEntry = records.find(r => r.event === 'FUNCTION_ENTER' && r.functionName === 'child');
    assert.equal(childEntry.parentSpanId, parentEntry.spanId);
    assert.ok(records.filter(r => r.event === 'FUNCTION_EXIT').every(r => r.durationMs >= 0));
    assert.ok(!f.out.join('').includes('transaction-one') && !f.out.join('').includes('transaction-two'));
    for (const requestId of ids) assert.ok(records.filter(r => r.requestId === requestId).every(r => r.transactionId === MASKED));
  } finally { await f.logger.close(); }
});

test('tracing propagates the identical exception and preserves original stack/message once per error', async () => {
  const f = memory(); const error = new Error('private-untrusted-error');
  error.stack = 'Error: private-untrusted-error\n at fn (/workspace/support-bot/src/http.ts:1:2)';
  const child = traceFunction('test', 'childFailure', () => { throw error; });
  const parent = traceFunction('test', 'parentFailure', () => child());
  try {
    assert.throws(() => runWithLogContext(f.logger, parent), e => e === error);
    await f.logger.flush();
    const failures = f.records().filter(r => r.event === 'FUNCTION_ERROR'); assert.equal(failures.length, 2);
    assert.equal(failures.filter(r => r.stack).length, 1); assert.equal(failures.filter(r => r.errorMessage).length, 1);
    assert.equal(failures.find(r => r.stack).stack, error.stack);
    assert.equal(failures.find(r => r.errorMessage).errorMessage, error.message);
  } finally { await f.logger.close(); }
});

test('function tracing can be disabled without altering sync/async behavior', async () => {
  const f = memory({ LOG_FUNCTION_TRACE: false });
  try {
    assert.equal(runWithLogContext(f.logger, () => traceFunction('test', 'disabled', () => 42)()), 42);
    assert.equal(await runWithLogContext(f.logger, () => traceFunction('test', 'disabledAsync', async () => 43)()), 43);
    await f.logger.flush(); assert.equal(f.out.length, 0);
  } finally { await f.logger.close(); }
});

test('async tracing preserves rejected error identity and error serialization never invokes an untrusted stack getter', async () => {
  const f = memory(); let invoked = false;
  const error = new Error('private-async-error');
  Object.defineProperty(error, 'stack', { get() { invoked = true; return 'private-stack'; } });
  const traced = traceFunction('test', 'asyncFailure', async () => { await Promise.resolve(); throw error; });
  try {
    await assert.rejects(() => runWithLogContext(f.logger, traced), e => e === error);
    await f.logger.flush();
    assert.equal(invoked, false);
    assert.equal(f.records().filter(r => r.event === 'FUNCTION_ERROR').length, 1);
    assert.ok(f.out.join('').includes('private-async-error'));
    assert.ok(!f.out.join('').includes('private-stack'));
    assert.equal(f.records().find(r => r.event === 'FUNCTION_ERROR').stack.omittedReason, 'unsafe-accessor');
  } finally { await f.logger.close(); }
});

test('background operations remain correlated when function tracing is disabled', async () => {
  const f = memory({ LOG_FUNCTION_TRACE: false });
  setDefaultLogger(f.logger);
  try {
    const background = traceFunction('test', 'background', async () => {
      f.logger.emit('info', 'DIAGNOSTIC', { phase: 'start' });
      await Promise.resolve(); f.logger.emit('info', 'DIAGNOSTIC', { phase: 'end' });
      return getLogContext()!.requestId;
    });
    const id = await background(); await f.logger.flush();
    assert.equal(f.records().length, 2); assert.ok(f.records().every(r => r.requestId === id));
    assert.equal(getLogContext(), undefined);
  } finally { setDefaultLogger(undefined); await f.logger.close(); }
});

test('short valid transaction IDs are masked as data without corrupting function names or controlled error codes', async () => {
  const f = memory();
  try {
    runWithLogContext(f.logger, () => {
      setTransactionContext('D');
      f.logger.emit('error', 'DIAGNOSTIC', { functionName: 'buildDiagnosticContext', module: 'providers',
        note: "Transaction 'D' was not found", error: new ServiceError('INVALID_INPUT', 'untrusted') });
    });
    await f.logger.flush();
    const record = f.records()[0];
    assert.equal(record.functionName, 'buildDiagnosticContext'); assert.equal(record.errorCode, 'INVALID_INPUT');
    assert.equal(record.note, `Transaction '${MASKED}' was not found`); assert.equal(record.transactionId, MASKED);
  } finally { await f.logger.close(); }
});
