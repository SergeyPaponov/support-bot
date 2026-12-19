import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeTransaction } from '../src/analysis/error-analysis-engine.js';
import { resultSchema } from '../src/analysis/contracts.js';
import { buildTransactionContext } from '../src/transaction/context-builder.js';
import { loadPolicy, policySchema } from '../src/sanitization/policy.js';
import { sanitizeTransaction } from '../src/sanitization/transaction-sanitizer.js';
import type { SplunkRow } from '../src/splunk.js';

const values = ['VALIDATION','FORMAT','AUTHN','AUTHZ','THROTTLE','ROUTE','REJECT','MAPPING','CONTRACT_MAPPING',
  'CONNECT','TIMEOUT','PROVIDER','INTERNAL','UNMAPPED'].map(v=>'DEMO_'+v);
const policy = policySchema.parse({...loadPolicy(),transactionRules:[
  {path:'/raw',action:'sanitize_nested'},
  {path:'/raw/errorCode',action:'allow',format:'json',values},
  {path:'/raw/other',action:'allow',format:'json',values},
  {path:'/raw/message',action:'sanitize_template',format:'json',templateId:'DEMO_REJECTION',
    template:'Synthetic rejection',parameters:[]},
]});
const apic = (status_code:number,code?:string):SplunkRow => ({index:'api',status_code,
  _raw:JSON.stringify(code ? {errorCode:'DEMO_'+code} : {})});
const ace = (step:string,status?:number,code?:string,group='groupA'):SplunkRow =>
  ({...apic(status ?? 200,code),status_code:status,index:'ace',step,ace_transaction_id:group});
function context(rows:SplunkRow[]) {
  const input = buildTransactionContext(rows.map(row=>({global_transaction_id:'synthetic',...row})),
    'synthetic',{SPLUNK_INDEX_APIC:'api',SPLUNK_INDEX_ACE:'ace'});
  const result = sanitizeTransaction({...input,config:{},policy});
  if (result.status === 'BLOCKED') assert.fail(result.reason);
  return result.context;
}
function check(...rows:SplunkRow[]) {
  const c = context(rows);
  const r = analyzeTransaction(c);
  assert.deepEqual(r.observations.map(o=>o.eventId),c.timeline.map(e=>e.eventId));
  for (const o of r.observations) {
    assert.equal(o.groupRef,c.aceTransactions.find(g=>g.eventIds.includes(o.eventId))?.groupRef);
    if (o.statusCertainty !== 'CONFIRMED') assert.equal(o.httpStatus,undefined);
  }
  for (const d of r.diagnoses) {
    assert.ok(c.timeline.some(e=>e.eventId===d.eventId));
    assert.notEqual(d.rootCauseConfidence,'HIGH');
    if (d.category === 'UNKNOWN') assert.equal(d.suspectedOrigin,'UNKNOWN');
    else {
      assert.ok(d.factIndex !== undefined);
      assert.ok(c.evidence.find(e=>e.eventId===d.eventId)?.facts[d.factIndex]);
    }
  }
  assert.doesNotMatch(JSON.stringify(r),/DEMO_|groupA|groupB|synthetic|PRIVATE/);
  return r;
}

test('1. direct validation evidence requires contract even on 500, preserves ambiguous identity',()=>{
  const r = check({...apic(500,'VALIDATION'),api_name:['a','b']});
  assert.equal(r.diagnoses[0]?.category,'REQUEST_VALIDATION');
  assert.equal(r.analysisPlan.strategy,'CONTRACT_ANALYSIS');
  assert.equal(r.analysisPlan.swagger,'REQUIRED');
  assert.equal(r.analysisPlan.apiIdentity,'AMBIGUOUS');
  assert.ok(r.analysisPlan.reasonCodes.includes('API_IDENTITY_UNRESOLVED'));
});
test('2. provider 200 does not refute a business rejection and echoed 400 is not another cause',()=>{
  const r = check(apic(400),ace('FromProvider',200),ace('Response',400,'REJECT'));
  assert.ok(r.observations[1]?.reasonCodes.includes('HTTP_SUCCESS'));
  const strongest = r.diagnoses.filter(d=>d.strongest);
  assert.deepEqual(strongest.map(d=>d.category),['BUSINESS_REJECTION']);
  assert.equal(strongest[0]?.suspectedOrigin,'ACE_OR_BACKEND');
  assert.ok(r.limitations.includes('POSSIBLE_PROPAGATION'));
  assert.equal(r.analysisPlan.swagger,'NOT_REQUIRED');
});
test('3. provider error-level event outweighs repeated HTTP 500 without proving backend failure',()=>{
  const r = check(apic(500),{...ace('FromProviderPS10'),log_level:'Error'},ace('Response',500));
  const d = r.diagnoses.find(d=>d.strongest);
  assert.equal(d?.observedLocation,'PROVIDER_RESPONSE');
  assert.equal(d?.suspectedOrigin,'UNKNOWN');
  assert.equal(r.analysisPlan.swagger,'NOT_REQUIRED');
});
test('4. security classification needs approved evidence',()=>{
  for (const [status,code,category] of [[401,'AUTHN','AUTHENTICATION'],[403,'AUTHZ','AUTHORIZATION']] as const) {
    assert.equal(check(apic(status)).diagnoses[0]?.category,'UNKNOWN');
    const r = check(apic(status,code));
    assert.equal(r.diagnoses[0]?.category,category);
    assert.equal(r.diagnoses[0]?.suspectedOrigin,'UNKNOWN');
    assert.equal(r.analysisPlan.strategy,'SECURITY_ANALYSIS');
  }
});
test('5. timeout requires explicit evidence, not latency or 504',()=>{
  assert.equal(check({...apic(504),duration_ms:59000}).diagnoses[0]?.category,'UNKNOWN');
  const r = check(ace('FromProvider',504,'TIMEOUT'));
  assert.equal(r.diagnoses[0]?.category,'TIMEOUT');
  assert.equal(r.analysisPlan.swagger,'NOT_REQUIRED');
  assert.equal(r.analysisPlan.strategy,'INFRASTRUCTURE_ANALYSIS');
});
test('6. mapping depends on explicit contract relevance',()=>{
  for (const code of ['MAPPING','CONTRACT_MAPPING']) {
    const r = check(ace('Response',500,code));
    assert.equal(r.diagnoses[0]?.category,'TRANSFORMATION_OR_MAPPING');
    assert.equal(r.analysisPlan.swagger,code==='MAPPING'?'NOT_REQUIRED':'OPTIONAL');
  }
});
test('7. conflicting and candidate statuses never become confirmed errors',()=>{
  const r = check({index:'api',status_code:[200,500]});
  assert.equal(r.outcome,'INSUFFICIENT_EVIDENCE');
  assert.equal(r.diagnoses.length,0);
  assert.ok(r.limitations.includes('CONFLICTING_STATUS'));
  assert.equal(check({index:'ace',raw_status_code:500,returnCode:500,is_error:1}).diagnoses.length,0);
  const mixed = check({...apic(400,'VALIDATION'),raw_status_code:200});
  assert.equal(mixed.diagnoses[0]?.categoryConfidence,'LOW');
  assert.equal(mixed.analysisPlan.swagger,'OPTIONAL');
});
test('8. APIC alone does not establish pre-ACE rejection or Swagger need',()=>{
  const r = check(apic(400));
  assert.equal(r.diagnoses[0]?.observedLocation,'APIC');
  assert.equal(r.diagnoses[0]?.category,'UNKNOWN');
  assert.ok(r.limitations.includes('NO_ACE'));
  assert.equal(r.analysisPlan.swagger,'NOT_REQUIRED');
});
test('9. independent ACE groups retain distinct diagnoses and never complete each other',()=>{
  const r = check(ace('ToProvider',500,'CONNECT'),ace('FromProvider',500,'PROVIDER','groupB'));
  assert.deepEqual(r.diagnoses.map(d=>d.category),['CONNECTIVITY','PROVIDER_ERROR']);
  assert.ok(r.limitations.includes('MISSING_PROVIDER_RESPONSE'));
  assert.ok(!r.limitations.includes('POSSIBLE_PROPAGATION'));
  assert.equal(r.analysisPlan.strategy,'GENERAL_ERROR_ANALYSIS');
  assert.equal(r.analysisPlan.swagger,'NOT_REQUIRED');
});
test('10. successful observations do not prove completion',()=>{
  const r = check(apic(200),ace('ToProvider',200));
  assert.equal(r.outcome,'NO_ERROR_OBSERVED');
  assert.ok(r.limitations.includes('MISSING_PROVIDER_RESPONSE'));
  assert.equal(r.diagnoses.length,0);
});
test('11. incomplete discovery uses metadata only',()=>{
  const r = check(apic(400,'VALIDATION'),{index:'ace',_raw:'PRIVATE malformed'});
  assert.equal(r.metadataOnly,true);
  assert.ok(r.limitations.includes('DETAILS_WITHHELD'));
  assert.equal(r.diagnoses[0]?.category,'UNKNOWN');
  assert.equal(r.analysisPlan.swagger,'NOT_REQUIRED');
});
test('12. intentional omissions preserve normal analysis',()=>{
  const r = check({index:'api',status_code:200,is_error:0},ace('Response',400,'REJECT'));
  assert.equal(r.metadataOnly,false);
  assert.ok(!r.limitations.includes('MISSING_DETAILS'));
  assert.equal(r.diagnoses[0]?.category,'BUSINESS_REJECTION');
});
test('13. deterministic, strict, issued inputs only',()=>{
  const c = context([apic(400,'VALIDATION')]);
  const r = analyzeTransaction(c);
  assert.deepEqual(r,analyzeTransaction(c));
  assert.deepEqual(r,check(apic(400,'VALIDATION')));
  assert.throws(()=>analyzeTransaction({...c}),TypeError);
  assert.throws(()=>analyzeTransaction(JSON.parse(JSON.stringify(c))),TypeError);
  assert.equal(resultSchema.safeParse({...r,raw:'PRIVATE'}).success,false);
});
test('14. empty, conflicting and unverified transactions have no diagnosis',()=>{
  for (const r of [check(),check({...apic(500),global_transaction_id:undefined},{...apic(500),global_transaction_id:'other'})]) {
    assert.equal(r.outcome,'INSUFFICIENT_EVIDENCE');
    assert.equal(r.diagnoses.length,0);
    assert.equal(r.analysisPlan.strategy,'INSUFFICIENT_EVIDENCE');
  }
});
test('unknown source, ungrouped events, arbitrary text and wrong paths grant no classification',()=>{
  const r = check({...apic(500,'REJECT'),index:'unknown'},
    {...ace('ToProvider',500),ace_transaction_id:undefined},
    {...ace('FromProvider',500),ace_transaction_id:undefined},
    {index:'api',_raw:'{"other":"DEMO_TIMEOUT","message":"timeout PRIVATE"}',status_code:500});
  assert.ok(r.limitations.includes('UNKNOWN_SOURCE'));
  assert.ok(r.limitations.includes('UNCERTAIN_GROUPING'));
  assert.ok(r.limitations.includes('MISSING_PROVIDER_RESPONSE'));
  assert.ok(r.diagnoses.every(d=>d.category==='UNKNOWN'));
});
test('approved template and remaining synthetic categories use exact mappings',()=>{
  assert.equal(check({index:'ace',_raw:'{"message":"Synthetic rejection"}'}).diagnoses[0]?.category,'BUSINESS_REJECTION');
  for (const [code,category] of Object.entries({FORMAT:'REQUEST_FORMAT',THROTTLE:'RATE_LIMIT',ROUTE:'ROUTING',
    INTERNAL:'INTERNAL_TECHNICAL_ERROR',UNMAPPED:'UNKNOWN'}))
    assert.equal(check(apic(500,code)).diagnoses[0]?.category,category);
});
test('multiple authorized signals on one event retain fact references and lower cause confidence',()=>{
  const r = check({index:'api',status_code:400,_raw:'{"errorCode":"DEMO_VALIDATION","message":"Synthetic rejection"}'});
  assert.deepEqual(r.diagnoses.map(d=>d.factIndex),[0,1]);
  assert.ok(r.diagnoses.every(d=>d.suspectedOrigin==='UNKNOWN' && d.categoryConfidence==='LOW'));
  assert.ok(r.limitations.includes('MULTIPLE_CLASSIFICATIONS'));
  assert.equal(r.analysisPlan.swagger,'OPTIONAL');
});
test('only compatible repeated HTTP errors carry the possible propagation marker',()=>{
  const r = check(apic(500),ace('Response',500),ace('Response',400,undefined,'groupB'));
  assert.deepEqual(r.observations.map(o=>o.reasonCodes.includes('POSSIBLE_PROPAGATION')),[true,true,false]);
  assert.ok(r.diagnoses.every(d=>d.category==='UNKNOWN'));
});
