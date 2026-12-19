import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildTransactionContext } from '../src/transaction/context-builder.js';
import { normalizeField, httpStatus, utc } from '../src/transaction/fields.js';
import { parseSplunkResponse, type SplunkRow } from '../src/splunk.js';
import { buildSplunkSearch, projection } from '../src/splunk-search.js';
import { createLogger } from '../src/logger.js';
import { runWithLogContext } from '../src/observability/context.js';
import { traceFunction } from '../src/observability/tracing.js';

const mapping = { SPLUNK_INDEX_APIC: 'gateway', SPLUNK_INDEX_ACE: 'integration' };
const globalId = 'synthetic-global';
const base = { global_transaction_id: globalId, _time: '2026-10-01T00:00:00Z' };
const apic: SplunkRow = { ...base, index: 'gateway', api_ref: 'demo:1.0', org_name: 'org', catalog_id: 'cat' };
const ace = (step: string, extra: Partial<SplunkRow> = {}): SplunkRow =>
  ({ ...base, index: 'integration', step, ace_transaction_id: 'A', service: ['Demo', 'Demo'], ...extra });
function build(results: SplunkRow[]) {
  return buildTransactionContext(parseSplunkResponse(JSON.stringify({ results })), globalId, mapping);
}
test('both projections detect any multivalue error before optional suppression', () => {
  for (const mode of ['error-details', 'full-details'] as const) {
    const spl = buildSplunkSearch('gateway', 'integration', globalId, mode);
    assert.ok(spl.includes('mvfind(status'));
    assert.ok(spl.includes('mvfind(log_level'));
    assert.ok(spl.includes('mvdedup(mvappend(status_code, raw_status_code, returnCode, raw_return_code))'));
    for (const field of projection) assert.ok(spl.split('table ').at(-1)!.split(', ').includes(field));
    if (mode === 'error-details') assert.ok(spl.indexOf('eval is_error') < spl.indexOf('eval _raw'));
    else assert.ok(!spl.includes('eval _raw'));
  }
});
test('A: final APIC 400 at start, provider 200 and detailed ACE rejection', () => {
  const { context: c } = build([{ ...apic, status: '400 Bad Request', _raw: '{}' }, ace('HttpRequest'),
    ace('Request'), ace('ToProvider'), ace('FromProvider', { status: [200, '200'], provider: 'P' }),
    ace('Response', { status: 400, _raw: '{"errorCode":"synthetic-code"}' })]);
  assert.deepEqual(c.timeline.map(e => e.eventType), ['APIC_TRANSACTION', 'ACE_HTTP_REQUEST', 'ACE_REQUEST',
    'PROVIDER_REQUEST', 'PROVIDER_RESPONSE', 'ACE_RESPONSE']);
  assert.deepEqual(c.timeline.map(e => e.httpStatus), [400, undefined, undefined, undefined, 200, 400]);
  assert.equal(c.timeline[0]?.statusDescription, 'Bad Request');
  assert.equal(c.timeline[4]?.source, 'ACE');
  assert.equal(c.timeline[4]?.provider, 'P');
  assert.deepEqual(c.errorEvents.map(e => e.eventId), ['splunk:1', 'splunk:6']);
  assert.ok(c.errorEvents[1]?.indicators.some(i => i.type === 'EXPLICIT_ERROR_CODE'));
  assert.equal(c.timeline[5]?.detailAvailability, 'AVAILABLE');
  assert.equal(c.aceTransactions[0]?.eventIds.length, 5);
});
test('B: PS10 error without status alongside provider 200 and both 500s', () => {
  const { context: c } = build([{ ...apic, status: '500 Internal Server Error' }, ace('HttpRequest'), ace('Request'),
    ace('ToProviderPS10'), ace('ToProvider'), ace('FromProvider', { status: '200' }),
    ace('FromProviderPS10', { _raw: '{"commonData":{"logLevel":"Error"},"errorCode":"P"}', is_error: 1 }),
    ace('Response', { status: 500 })]);
  assert.equal(c.timeline.length, 8);
  assert.equal(c.timeline[3]?.eventType, 'PROVIDER_REQUEST');
  assert.equal(c.timeline[6]?.originalStep, 'FromProviderPS10');
  assert.equal(c.timeline[6]?.eventType, 'PROVIDER_RESPONSE');
  assert.equal(c.timeline[6]?.httpStatus, undefined);
  assert.equal(c.timeline[5]?.httpStatus, 200);
  assert.deepEqual(c.errorEvents.map(e => e.eventId), ['splunk:1', 'splunk:7', 'splunk:8']);
  assert.deepEqual(c.errorEvents[1]?.indicators.map(i => i.type), ['ACE_ERROR_LOG_LEVEL', 'SPL_ERROR_FLAG', 'EXPLICIT_ERROR_CODE']);
});
test('C: repeated and parallel calls, missing responses and uncertain groups', () => {
  const a = ace('ToProvider'), b = ace('ToProvider', { ace_transaction_id: 'B' });
  const { context: c } = build([apic, a, b, a, b, ace('Other', { ace_transaction_id: null }),
    ace('Request', { ace_transaction_id: ['A', 'B'] })]);
  assert.deepEqual(c.aceTransactions.map(g => g.eventIds), [['splunk:2', 'splunk:4'], ['splunk:3', 'splunk:5']]);
  assert.deepEqual(c.ungroupedEvents, ['splunk:6', 'splunk:7']);
  assert.equal(c.timeline[5]?.eventType, 'UNKNOWN');
  assert.equal(c.timeline.length, 7);
  assert.ok(c.dataAvailability.uncertainGrouping);
});
test('D: APIC only, projected identity, raw identity, distinct scopes and missing evidence', () => {
  const { context: c } = build([apic]);
  assert.equal(c.dataAvailability.ace, false);
  assert.equal(c.dataAvailability.apiIdentity, 'OBSERVED');
  assert.equal(c.apicTransactions[0]?.metadata?.org_name, 'org');
  const raw = { index: 'gateway', _raw: JSON.stringify({ event: { global_transaction_id: globalId, api_name: 'other',
    api_version: '2', org_id: 'O', catalog_name: 'C', transaction_id: 'local' } }) };
  const mixed = build([apic, raw]).context;
  assert.equal(mixed.apicTransactions[1]?.metadata?.transaction_id, 'local');
  assert.equal(mixed.dataAvailability.apiIdentity, 'AMBIGUOUS');
  assert.equal(build([]).context.dataAvailability.noResults, true);
  assert.equal(build([ace('Request')]).context.dataAvailability.apiIdentity, 'MISSING');
  assert.equal(buildTransactionContext([], globalId, mapping, 'full-details', 'TRUNCATED').context.dataAvailability.searchState, 'TRUNCATED');
});
test('E: unrelated text hits and conflicting IDs cannot contribute confirmed errors or groups', () => {
  const { context: c } = build([apic, ace('Response', { global_transaction_id: 'other', status: 500 }),
    ace('Request', { global_transaction_id: null, _raw: JSON.stringify({ comment: globalId }) }),
    ace('Request', { _raw: '{"commonData":{"globalTransactionId":"other"}}' }),
    ace('Request', { global_transaction_id: [globalId, 'other'] })]);
  assert.deepEqual(c.excludedEvents, ['splunk:2', 'splunk:4', 'splunk:5']);
  assert.equal(c.unverifiedEvents[0]?.correlationStatus, 'UNVERIFIED');
  assert.equal(c.timeline.length, 1);
  assert.equal(c.correlationWarnings.length, 4);
  assert.equal(c.errorEvents.length + c.aceTransactions.length, 0);
});
test('raw ACE identifiers, unknown indexes and distinct values stay explicit', () => {
  const { context: c } = build([{ index: 'integration', _raw: JSON.stringify({ commonData: {
    globalTransactionId: globalId, transactionId: 'B', event: 'Response' } }) },
    { ...base, index: 'other', service: ['A', 'B', 'A'], status: ['200', '500'] }]);
  assert.equal(c.aceTransactions[0]?.aceTransactionId, 'B');
  assert.equal(c.events[1]?.source, 'UNKNOWN');
  assert.deepEqual(c.events[1]?.service, ['A','B']);
  assert.equal(c.events[1]?.httpStatus, undefined);
  assert.deepEqual(c.events[1]?.statusCandidates, [200, 500]);
  assert.ok(c.events[1]?.errorIndicators.some(i => i.type === 'CONFLICTING_STATUS'));
  assert.ok(c.normalizationWarnings.some(w => w.code === 'AMBIGUOUS_FIELD'));
});
test('scalar and numeric normalization never coerces arbitrary return codes', () => {
  assert.equal(normalizeField(null, undefined), undefined);
  assert.equal(normalizeField(['400', 400]), '400');
  assert.equal(normalizeField(0), '0');
  for (const v of ['099', '600', '4000', 'P500', '500X']) assert.equal(httpStatus(v).httpStatus, undefined);
  for (const v of ['100', '599']) assert.equal(httpStatus(v).httpStatus, Number(v));
  assert.equal(build([ace('FromProvider', { status: '500', returnCode: '500' })]).context.events[0]?.httpStatus, undefined);
});
test('offset, epoch seconds, milliseconds, fractional precision, ties, missing and invalid time', () => {
  assert.equal(utc('1970-01-01T02:00:00.123456+02:00'), utc('0.123456'));
  assert.equal(utc('1700000000123'), utc('1700000000.123'));
  assert.equal(utc('2026-02-30T00:00:00Z'), undefined);
  const { context: c } = build([{ ...apic, _time: null }, { ...apic, _time: 'bad' },
    { ...apic, _time: 2 }, { ...apic, exact_time: '1.000002' }, { ...apic, _time: '1.000001' }, { ...apic, _time: 2 }]);
  assert.deepEqual(c.timeline.map(e => e.originalPosition), [4, 3, 2, 5, 0, 1]);
  assert.equal(c.events[3]?.timestampSource, 'exact_time');
  assert.ok(c.dataAvailability.missingTimestamps);
});
test('detail availability requires mode and flag; opaque data and resource limits retain evidence', () => {
  const raw = ['<xml/>', "{'a':1}", 'bad', '['.repeat(33) + ']'.repeat(33), 'a'.repeat(262145)];
  const { context: c, evidence } = build([apic, { ...apic, is_error: 0 }, { ...apic, is_error: '1' }, { ...apic, _raw: raw }]);
  assert.deepEqual(c.events.map(e => e.detailAvailability), ['UNKNOWN', 'OMITTED_BY_SEARCH_MODE', 'MISSING', 'AVAILABLE']);
  assert.deepEqual(evidence.original('splunk:4')?._raw, raw);
  assert.equal(evidence.parsed('splunk:4').length, 0);
  assert.ok(c.normalizationWarnings.some(w => w.code === 'RAW_LIMIT'));
  assert.ok(c.normalizationWarnings.some(w => w.code === 'OPAQUE_RAW'));
  assert.equal(buildTransactionContext([apic], globalId, mapping, 'full-details').context.events[0]?.detailAvailability, 'MISSING');
  assert.throws(() => buildTransactionContext(Array(201).fill(apic), globalId, mapping), { code: 'LOG_LIMIT_EXCEEDED' });
});
test('latency carries evidence references without guessing units or pairing', () => {
  const { context: c, evidence } = build([{ ...apic, time_to_serve_request: '42', _raw: '{"latency_info":[{"task":5}]}' },
    ace('Response', { processTime: 1, duration_ms: 20 })]);
  assert.equal(c.events[0]?.latency.length, 2);
  assert.equal(c.events[1]?.latency[0]?.unit, undefined);
  assert.equal(c.events[1]?.latency[1]?.durationMs, 20);
  assert.equal(evidence.original(c.events[1]!.latency[0]!.eventId)?.processTime, 1);
});
test('trace and operational logs never include inputs, results, URI, errors or private evidence', () => {
  let logs = '';
  const logger = createLogger({ config: { LOG_LEVEL: 'trace', LOG_DESTINATION: 'stdout' }, stdout: line => { logs += line; } });
  const run = traceFunction('transaction', 'build', build);
  const result = runWithLogContext(logger, () => run([{ ...apic, uri_path: '/private-uri', error_message: 'private-message',
    _raw: JSON.stringify({ request_body: '{"account":"private-number"}', response_body: '<private-xml/>',
      authorization: 'Bearer private-secret', errorMessage: 'private-text' }) }]));
  assert.equal(result.evidence.parsed('splunk:1')[0]?.request_body, '{"account":"private-number"}');
  assert.doesNotMatch(JSON.stringify(result), /private-(number|xml|secret|text|message)/);
  return logger.close().then(() => {
    assert.match(logs, /TRANSACTION_NORMALIZED/);
    assert.match(logs, /FUNCTION_EXIT/);
    assert.doesNotMatch(logs, /private-|synthetic-global|Bearer|request_body/);
  });
});
test('structured latency stays private and contradictory status metadata remains unresolved', () => {
  const { context, evidence } = build([{ ...apic, latency_info: [{ task: 'private-task' }],
    status_code: 200, status: [200, 500], is_error: [0, 1] }]);
  assert.equal(context.events[0]?.httpStatus, undefined);
  assert.equal(context.events[0]?.detailAvailability, 'UNKNOWN');
  assert.equal(context.timeline[0]?.latency[0]?.field, 'latency_info');
  assert.deepEqual(evidence.original('splunk:1')?.latency_info, [{ task: 'private-task' }]);
  assert.doesNotMatch(JSON.stringify(context), /private-task/);
  assert.ok(context.normalizationWarnings.some(w => w.code === 'CONFLICTING_STATUS'));
});

test('CR-01/02: conflicting provider codes retain explicit HTTP semantics and uncertainty', () => {
  for (const [status_code, returnCode] of [[500, 200], [200, 500]] as const) {
    const event = build([ace('Response', { status_code, returnCode, status: [status_code, returnCode], is_error: 1,
      _raw: '{"sensitive":"private"}' })]).context.events[0]!;
    assert.equal(event.httpStatus, status_code);
    assert.equal(event.statusCertainty, 'CONFIRMED');
    assert.equal(event.providerReturnCodes, String(returnCode));
    assert.deepEqual(event.statusCandidates, [status_code, returnCode]);
    assert.equal(event.detailAvailability, 'AVAILABLE');
    assert.ok(event.errorIndicators.some(i => i.type === 'CONFLICTING_STATUS'));
    assert.equal(event.errorIndicators.some(i => i.type === 'HTTP_SERVER_ERROR'), status_code === 500);
    assert.equal(event.errorIndicators.some(i => i.type === 'POSSIBLE_HTTP_ERROR' &&
      i.certainty === 'CANDIDATE' && i.field === 'returnCode'), returnCode === 500);
  }
});
test('CR-02: the SPL alias cannot independently confirm its provider source', () => {
  const event = (fields: Partial<SplunkRow>) => build([ace('Response', fields)]).context.events[0]!;
  for (const fields of [{ returnCode: 400 }, { returnCode: 400, status: 400 }, { raw_return_code: '400', status: '400' }]) {
    const row = event(fields);
    assert.equal(row.httpStatus, undefined);
    assert.deepEqual(row.statusCandidates, [400]);
    assert.equal(row.statusCertainty, 'CANDIDATE');
    assert.ok(row.errorIndicators.every(i => i.certainty === 'CANDIDATE'));
  }
  assert.equal(event({ status_code: 400 }).httpStatus, 400);
  assert.equal(event({ status: '400 Bad Request' }).httpStatus, 400);
  assert.equal(event({ returnCode: 'P01' }).providerReturnCodes, 'P01');
  assert.deepEqual(event({ returnCode: 'P01' }).statusCandidates, []);
  const conflict = event({ status_code: [200, 500] });
  assert.equal(conflict.statusCertainty, 'AMBIGUOUS');
  assert.equal(conflict.httpStatus, undefined);
  assert.equal(event({}).errorIndicators.length, 0);
  assert.equal(event({ log_level: 'Error' }).errorIndicators[0]?.type, 'ACE_ERROR_LOG_LEVEL');
  const providerError = event({ status_code: 200, error_code: 'P', error_message: 'sensitive', is_error: 1 });
  assert.equal(providerError.httpStatus, 200);
  assert.deepEqual(providerError.errorIndicators.map(i => i.type), ['SPL_ERROR_FLAG', 'EXPLICIT_ERROR_CODE', 'EXPLICIT_ERROR_MESSAGE']);
});
test('CR-05: latency references recover projected, raw and commonData values privately', () => {
  const { context, evidence } = build([ace('Response', { duration_ms: '12.5', processTime: 19,
    _raw: '{"latency_info":[{"task":"private-task"}],"commonData":{"processTime":22}}' }),
    { ...apic, duration_ms: 0, time_to_serve_request: '90' }, apic, { ...apic, duration_ms: [1, 2] }]);
  const observations = context.events[0]!.latency;
  assert.equal(observations[2]?.durationMs, 12.5);
  assert.deepEqual(evidence.latency(observations[0]!), [[{ task: 'private-task' }]]);
  assert.equal(observations[0]?.interpretation, 'STRUCTURED');
  assert.deepEqual(evidence.latency(observations[1]!), [19, 22]);
  assert.equal(observations[1]?.interpretation, 'CONFLICT');
  assert.equal(context.events[1]?.latency[0]?.interpretation, 'UNKNOWN_UNIT');
  assert.equal(context.events[1]?.latency[1]?.durationMs, 0);
  assert.deepEqual(context.events[2]?.latency, []);
  assert.equal(context.events[3]?.latency[0]?.durationMs, undefined);
  assert.equal(JSON.stringify(evidence), '{}');
  assert.doesNotMatch(JSON.stringify(context), /private-task/);
});
test('CR-06: APIC and unknown indexes never affect ACE membership or grouping completeness', () => {
  const unknown = { ...base, index: 'unknown', ace_transaction_id: 'fake' };
  for (const rows of [[apic, unknown], [apic, unknown, ace('Response')]]) {
    const c = build(rows).context;
    assert.deepEqual(c.unknownSourceEvents, ['splunk:2']);
    assert.equal(c.timeline.length, rows.length);
    assert.deepEqual(c.ungroupedEvents, []);
    assert.equal(c.dataAvailability.uncertainGrouping, false);
    assert.equal(c.aceTransactions.length, rows.length - 2);
    assert.ok(c.aceTransactions.every(g => g.aceTransactionId === 'A'));
  }
});

test('CR-02: a repeated HTTP projection supplies no independent error evidence', () => {
  const event = build([ace('Response', { status: '400', status_code: 400 })]).context.events[0]!;
  assert.equal(event.httpStatus, 400);
  assert.deepEqual(event.errorIndicators.map(i => i.field), ['status_code']);
  assert.equal(event.statusObservations.find(o => o.field === 'status')?.semantics, 'DERIVED');
});

test('CR-04: the raw parsing budget stays independent of the larger response allowance', () => {
  const raw = JSON.stringify({ opaque: 'z'.repeat(240000) });
  const { context, evidence } = build(Array(5).fill({ ...apic, _raw: raw }));
  assert.equal(context.events.length, 5);
  assert.equal(evidence.parsed('splunk:4').length, 1);
  assert.equal(evidence.parsed('splunk:5').length, 0);
  assert.equal(evidence.original('splunk:5')?._raw, raw);
  assert.ok(context.normalizationWarnings.some(w => w.code === 'RAW_LIMIT' && w.eventId === 'splunk:5'));
});

test('WP7 projected ACE indicators survive absent nested fields and expose conflicting observations',()=>{
  const {context,evidence} = build([
    ace('Request',{status_code:200,is_error:0}),
    ace('Response',{log_level:'Error',error_code:'SYNTH',error_message:'synthetic',is_error:1,_raw:'{}'}),
    ace('FromProvider',{ace_transaction_id:['A','B'],log_level:['Info','Error'],error_code:['ONE','TWO'],
      error_message:['first','second'],is_error:1,_raw:'{}'}),
    ace('Response',{global_transaction_id:[globalId,'other']}),
  ]);
  assert.equal(context.events[0]!.detailAvailability,'OMITTED_BY_SEARCH_MODE');
  assert.equal(evidence.original('splunk:2')!._raw,'{}');
  for (const e of context.events.slice(1)) {
    assert.equal(e.detailAvailability,'AVAILABLE');
    for (const type of ['ACE_ERROR_LOG_LEVEL','EXPLICIT_ERROR_CODE','EXPLICIT_ERROR_MESSAGE'])
      assert.ok(e.errorIndicators.some(indicator=>indicator.type===type));
  }
  for (const field of ['ace_transaction_id','log_level','error_code','error_message'])
    assert.ok(context.normalizationWarnings.some(w=>w.eventId==='splunk:3' && w.field===field));
  assert.deepEqual(context.excludedEvents,['splunk:4']);
});
