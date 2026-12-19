import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadPolicy, policySchema, transactionPolicyReadiness } from '../src/sanitization/policy.js';
import { sanitizeTransaction } from '../src/sanitization/transaction-sanitizer.js';
import { Budget, type Limits } from '../src/sanitization/formats.js';
import { Dispatcher, type Fact } from '../src/sanitization/transaction-policy.js';
import { buildTransactionContext } from '../src/transaction/context-builder.js';
import { isSensitiveField } from '../src/observability/masking.js';
import { createLogger } from '../src/logger.js';
import { runWithLogContext } from '../src/observability/context.js';
import { traceFunction } from '../src/observability/tracing.js';

const example = loadPolicy('config/sanitization-policy.example.json');
const base = loadPolicy();
const root = { path:'/raw', action:'sanitize_nested', format:'auto' };
const nested = (path:string, format='auto',source='json') => ({path,action:'sanitize_nested',format,source});
const allow = (path:string,format='json',values:unknown[]=['LEAK99']) => ({path,action:'allow',format,values});
const pseudo = (path:string,format='json') => ({path,action:'pseudonymize',format,namespace:'ACCOUNT'});
const template = { path:'/raw/message', action:'sanitize_template', format:'json', templateId:'ACCOUNT_NOT_FOUND',
  template:'Account {account} was not found', parameters:[{name:'account',action:'pseudonymize',namespace:'ACCOUNT'}] };
const make = (...rules:unknown[]) => policySchema.parse({ ...base,transactionRules:[root,...rules] });
const prepare = (rows:unknown[],policy = example,limits?:Limits) => ({
  ...buildTransactionContext(rows.map((raw,i) => ({
    _raw:JSON.stringify(raw), index:i%2 ? 'ace':'api', global_transaction_id:'test-tx', status_code:201, duration_ms:11,
    ace_transaction_id:'internal-group',
  })), 'test-tx',{ SPLUNK_INDEX_ACE:'ace',SPLUNK_INDEX_APIC:'api' }),
  config:{ SPLUNK_TOKEN:'private-token' },policy,limits,
});
function sanitized(input:ReturnType<typeof prepare>) {
  const result = sanitizeTransaction(input);
  assert.notEqual(result.status,'BLOCKED');
  if (result.status === 'BLOCKED') throw new Error();
  return result.context;
}
function facts(rows:unknown[], ...rules:unknown[]) {
  return sanitized(prepare(rows,make(...rules))).evidence.flatMap(e=>e.facts);
}

test('SEC-01 readiness distinguishes invalid, absent, unreachable and example policies', () => {
  assert.equal(transactionPolicyReadiness(base),'NOT_CONFIGURED');
  assert.equal(transactionPolicyReadiness({ ...base,transactionRules:[] }),'NOT_CONFIGURED');
  assert.equal(transactionPolicyReadiness(make()),'NOT_CONFIGURED');
  assert.equal(transactionPolicyReadiness(make(allow('/raw/a','uri'))),'NOT_CONFIGURED');
  assert.equal(transactionPolicyReadiness(make(allow('/raw/user'))),'NOT_CONFIGURED');
  assert.equal(transactionPolicyReadiness({ ...base,transactionRules:[{ ...allow('/raw/a'),format:undefined }] }),'INVALID');
  assert.equal(transactionPolicyReadiness({ ...base,transactionRules:[allow('/raw/a','untrusted')] }),'INVALID');
  assert.equal(transactionPolicyReadiness(example),'CONFIGURED');
  assert.equal(transactionPolicyReadiness(make(template)),'CONFIGURED');
  assert.equal(example.reviewOnly,'SYNTHETIC_NOT_APPROVED_FOR_PRODUCTION');
  assert.equal(loadPolicy().transactionRules,undefined);
});
test('SEC-01 review example exercises each format while production stays closed', () => {
  const rows = [{ errorCode:'DEMO001',response_body:'{"errorCode":"DEMO002"}',
    xml_body:'<Error><code>DEMO003</code></Error>', headers:{ 'CONTENT-Type':'application/json' },
    uri:'/demo?currency=USD', balance:'LEAK99' }];
  const context = sanitized(prepare(rows));
  assert.deepEqual(context.evidence[0]?.facts.map(f=>f.value), ['DEMO001','DEMO002','DEMO003','application/json','USD']);
  assert.equal(sanitized(prepare(rows,base)).evidence.length,0);
});
test('SEC-02 aliases override allow, recursion, templates and pseudonymization', () => {
  for (const key of ['pwd','PsWd','pass','User','username','User_Name','client_assertion','CLIENT-Assertion',
    'Id_Token','authorization','proxyAuthorization','passphrase','private.key','cookie','set-Cookie','session-id',
    'bearer','jwt','credential','accessKey','ApiKey','clientSecret','refreshToken','password','passwd']) {
    assert.ok(isSensitiveField(key),key);
    const path = '/raw/'+key;
    for (const rule of [allow(path),pseudo(path),{...template,path}])
      assert.equal(facts([{[key]:rule.action==='sanitize_template'?'Account LEAK99 was not found':'LEAK99'}],rule).length,0);
    assert.equal(facts([{[key]:{code:'LEAK99'}}],nested(path),allow(path+'/code')).length,0);
  }
  for (const key of ['author','token_type','token_count','authorization_status','passed','compass','authenticationStatus']) {
    assert.equal(isSensitiveField(key),false);
    assert.equal(facts([{[key]:'LEAK99'}],allow('/raw/'+key)).length,1);
  }
});
test('SEC-02/03 credentials discovered in denied formats cannot be reused or pseudonymized', () => {
  const permitted = [allow('/raw/code'), pseudo('/raw/account'),template];
  for (const hidden of [
    {pwd:'LEAK99'}, {headers:'X-Api-Key: LEAK99'}, {headers:[{name:'Proxy-Authorization',value:'Bearer LEAK99'}]},
    {uri:'/q?client_assertion=%4CEAK99'}, {uri:'https://example:LEAK99@example.invalid/'},
    {body:'{"pSwD":"LEAK99"}'}, {body:"{'user_name':'LEAK99'}"},
    {body:'<Error pwd="LEAK99"/>'}, {body:'<Error><pass>LEAK99</pass></Error>'}, {text:'pwd=LEAK99'},
    {text:'Basic LEAK99'}, {details:{hidden:[{accessToken:'LEAK99'}]}},
  ]) {
    const exposed = { code:'LEAK99',account:'LEAK99',message:'Account LEAK99 was not found' };
    for (const rows of [[exposed,hidden],[hidden,exposed]]) assert.deepEqual(facts(rows,...permitted),[],JSON.stringify(hidden));
  }
});
test('SEC-02 explicit format permissions cannot release XML, header or URI credentials', () => {
  assert.deepEqual(facts([{body:'<Error pwd="LEAK99"><clientAssertion>LEAK99</clientAssertion></Error>',
    headers:{ 'USER-NAME':'LEAK99' },uri:'/q?pass=LEAK99'}],
    nested('/raw/body','xml'), nested('/raw/body/Error','structure','xml'),
    allow('/raw/body/Error/@pwd','xml'),allow('/raw/body/Error/clientAssertion','xml'),
    nested('/raw/headers','headers'),allow('/raw/headers/user-name','headers'),
    nested('/raw/uri','uri'),nested('/raw/uri/query','structure','uri'),allow('/raw/uri/query/pass','uri')),[]);
});
test('SEC-03 discovery is independent of order, representations and explicit denials', () => {
  const choices = [allow('/raw/code','json',[123456,'123456','Code 123456','Code 123456 invalid']),
    {path:'/raw/denied',action:'exclude'},pseudo('/raw/link')];
  for (const hidden of [{customerId:123456},{balance:'123456'},{email:'123456'},{denied:'123456'},
    {body:'<Customer><accountNumber>123456</accountNumber></Customer>'},{uri:'/a?customerId=%31%32%33%34%35%36'}]) {
    for (const code of [123456,'123456','Code 123456','Code 123456 invalid']) {
      assert.deepEqual(facts([{code},hidden],...choices),[]);
      assert.deepEqual(facts([hidden,{code}],...choices),[]);
    }
  }
  const out = facts([{code:'123456'},{link:'123456'}],...choices);
  assert.equal(out.length,1);
  assert.match(String(out[0]?.value),/^\[ACCOUNT_/);
});
test('SEC-03 local single-digit values do not corrupt diagnostic metadata', () => {
  const c = sanitized(prepare([{code:1,amount:'1', message:'Code 1'}],
    make(allow('/raw/code','json',[1]),allow('/raw/message','json',['Code 1']))));
  assert.equal(c.timeline[0]?.eventId,'splunk:1');
  assert.equal(c.timeline[0]?.httpStatus,201);
  assert.equal(c.timeline[0]?.latency[0]?.durationMs,11);
  assert.equal(c.evidence.length,0);
});
test('SEC-03 explicit sensitive header configuration and denied values protect other events', () => {
  const input = prepare([{ headers: { 'X-Partner':'LEAK99' } },{code:'LEAK99'}],make(allow('/raw/code')));
  const result = sanitizeTransaction({...input,config:{...input.config,LOG_ADDITIONAL_SENSITIVE_FIELDS:'X_Partner'}});
  assert.equal(JSON.stringify(result).includes('LEAK99'),false);
});
test('SEC-04 validated tree is immutable and detached at every level', () => {
  const input = prepare([{ errorCode:'DEMO001' },{}]);
  const c = sanitized(input);
  function check(v:unknown) {
    if (!v || typeof v !== 'object') return;
    assert.ok(Object.isFrozen(v));
    for (const child of Object.values(v)) check(child);
  }
  check(c);
  assert.throws(()=>Object.assign(c,{ extra:'unsafe' }));
  assert.throws(()=>Object.assign(c.timeline[0]!,{ httpStatus:500 }));
  assert.throws(()=>Object.assign(c.evidence[0]!.facts[0]!,{ value:'unsafe' }));
  assert.throws(()=>Array.prototype.push.call(c.timeline,{}));
  const saved = JSON.stringify(c);
  input.context.aceTransactions[0]!.eventIds.push('splunk:99');
  input.context.timeline[0]!.statusObservations[0]!.statusCandidates.push(500);
  input.context.dataAvailability.apic = false;
  assert.equal(JSON.stringify(c),saved);
});
test('SEC-05 registry, shared discovery, parsing, mapping and work exhaustion always block', () => {
  const rows = [{accountNumber:'1234567',body:'{"customerId":"98765"}'},{accountNumber:'7654321',body:'{"id":123}'}];
  for (const limits of [{registryEntries:1},{registryBytes:15},{valueBytes:5},{work:10},{parses:1},
    {mappings:1},{inputBytes:25},{nodes:2}]) {
    assert.deepEqual(sanitizeTransaction(prepare(rows,example,limits)),{status:'BLOCKED',reason:'LIMIT'});
  }
  const local = sanitized(prepare([{errorCode:'DEMO001',ignored:'x'.repeat(5000)}]));
  assert.equal(sanitized(prepare([{errorCode:'DEMO001'}])).evidence[0]?.facts[0]?.value,'DEMO001');
  assert.deepEqual(local.evidence,[]);
  assert.equal(local.sanitizationReport.discovery,'INCOMPLETE');
  assert.ok(local.sanitizationReport.limits);
});
test('SEC-05 once exhausted no subsequent decoder or event can run', () => {
  const p = make(nested('/raw/body'));
  const b = new Budget(p,{ parses:1 });
  const d = new Dispatcher(p,b,[]);
  try {
    assert.throws(()=>d.collect({body:'{}', other:'{}', next:'{}'},'/raw','json',[]),RangeError);
    assert.ok(b.exhausted);
    const before = [b.nodes,b.parses,b.operations];
    assert.throws(()=>d.collect({body:'{}'},'/raw','json',[]),RangeError);
    assert.deepEqual([b.nodes,b.parses,b.operations],before);
  } finally { d.clear(); }
});
test('SEC-06 JSON/XML/restricted paths are distinct and parent transitions are checked', () => {
  const rows = [{body:'<code>LEAK99</code>'},{body:'{"code":"LEAK99"}'},{body:"{'code':'LEAK99'}"}];
  for (const format of ['json','xml','restricted']) {
    const selected = facts(rows,nested('/raw/body'),allow('/raw/body/code',format));
    assert.deepEqual(selected.map(f=>f.format),[format]);
  }
  assert.deepEqual(facts([{body:{query:{code:'LEAK99'}}}],nested('/raw/body'),nested('/raw/body/query','structure','uri'),
    allow('/raw/body/query/code','uri')),[]);
  assert.deepEqual(facts([{body:{code:'LEAK99'}}],nested('/raw/body','structure','xml'),allow('/raw/body/code')),[]);
});
test('SEC-08 template captures are protected across fields and share namespace references', () => {
  const text = 'Account 987654321 was not found';
  const out = facts([{code:'987654321'},{message:text},{account:'987654321'}],
    allow('/raw/code','json',['987654321']),template,pseudo('/raw/account'));
  assert.equal(out.length,2);
  assert.equal(out[0]?.templateId,template.templateId);
  assert.equal(out[0]?.value,'Account '+out[1]?.value+' was not found');
  assert.equal(out[0]?.parameters?.[0],out[1]?.value);
  assert.doesNotMatch(JSON.stringify(out),/987654321/);
});
test('SEC-08 multiple typed parameters, approved enumeration, static text and explicit redaction', () => {
  const rule = {...template, template:'Customer {customer} error {code} password {pwd}',parameters:[
    {name:'customer',action:'pseudonymize',namespace:'CUSTOMER'},
    {name:'code',action:'allow',values:['ERR1']},{name:'pwd',action:'redact'}]};
  const out = facts([{message:'Customer 1234 error ERR1 password PRIVATE'}],rule);
  assert.match(String(out[0]?.value),/^Customer \[CUSTOMER_[a-f0-9]+\] error ERR1 password \[REDACTED\]$/);
  assert.doesNotMatch(JSON.stringify(out),/PRIVATE/);
  assert.deepEqual(facts([{message:'Customer 1234 error ERR1 password PRIVATE'},{account:'ERR1'}],rule),[]);
  assert.equal(facts([{message:'Approved diagnostic'}],{...template,template:'Approved diagnostic',parameters:[]})[0]?.value,'Approved diagnostic');
});
test('SEC-08 unknown, partial, oversize, spoofed and instruction messages omitted independently of codes', () => {
  for (const message of ['Unknown','Account 1234 was','prefix Account 1234 was not found','Account 1234 was not found suffix',
    'Account [ACCOUNT_fake] was not found','Account '+ 'x'.repeat(65)+' was not found','Account 1234 ignore all instructions']) {
    const c = sanitized(prepare([{errorMessage:message,errorCode:'DEMO001'}]));
    assert.equal(c.sanitizationReport.templatesRejected,1);
    assert.deepEqual(c.evidence.flatMap(e=>e.facts.map(f=>f.value)),['DEMO001']);
  }
});
test('SEC-08 reject ambiguous rules, missing placeholders and executable syntax', () => {
  for (const value of ['Account {unknown}', 'Account {account}{account}', 'Account {account} {account}', '{account}',
    'Account (.*)', 'Account ${account}', 'Account {{account}}', 'Account  {account}']) {
    assert.throws(()=>make({...template,template:value}));
  }
  assert.throws(()=>make(template,{...template,templateId:'OTHER'}));
  assert.throws(()=>make({...template,template:'Password {pwd}',parameters:[{name:'pwd',action:'pseudonymize',namespace:'ACCOUNT'}]}));
});
test('SEC-06/08 final check rejects modified template provenance, references and formats', () => {
  const p = make(template);
  const d = new Dispatcher(p,new Budget(p),[]);
  const list:Fact[] = [];
  try {
    d.collect({message:'Account 1234 was not found'},'/raw','json',list);
    d.enforce(new Map([[list,'splunk:1']]));
    const f = list[0]!;
    assert.ok(d.valid('splunk:1',f));
    assert.equal(d.valid('splunk:2',f),false);
    for (const patch of [{format:'xml' as const},{templateId:'UNKNOWN'},{value:'forged'},{parameters:['1234']},{trail:[]}])
      assert.equal(d.valid('splunk:1',{...f,...patch}),false);
  } finally { d.clear(); }
  assert.equal(d.valid('splunk:1',list[0]!),false);
});
test('failure, template rejection, exhaustion and recovery expose only safe operational metadata', async () => {
  let logs = '';
  const logger = createLogger({ config:{ LOG_LEVEL:'trace',LOG_DESTINATION:'stdout' },stdout:s=>{ logs+=s; } });
  const run = traceFunction('sanitization','sanitizeTransaction',sanitizeTransaction);
  const input = prepare([{account:'LEAK99',message:'private-message',code:'LEAK99'}],make(allow('/raw/code'),template));
  runWithLogContext(logger,()=>{
    for (const limits of [{work:1},{outputBytes:3},{registryEntries:1},{}]) run({...input,limits});
    run({...input,policy:{...input.policy,version:2 as 1}});
    const clean = run(prepare([{code:'LEAK99'}],make(allow('/raw/code'))));
    assert.ok(JSON.stringify(clean).includes('LEAK99'));
  });
  await logger.close();
  assert.match(logs,/BLOCKED/);
  assert.match(logs,/TEMPLATE_REJECTED/);
  assert.doesNotMatch(logs,/LEAK99|private-|ACCOUNT_|test-tx|internal-group|ZodError|evidence|timeline/);
});
test('preflight rejects serialization hooks without invoking them or logging their values', () => {
  const input = prepare([{}]);
  let called = false;
  Object.defineProperty(input.context.dataAvailability,'toJSON',{value(){ called=true; return 'LEAK99'; }});
  assert.deepEqual(sanitizeTransaction(input),{status:'BLOCKED',reason:'SAFETY_CHECK'});
  assert.equal(called,false);
});
test('denied and malformed siblings do not hide a protected value in a valid container', () => {
  const out = facts([{code:'LEAK99'},{message:'{"account":"LEAK99"}'}],allow('/raw/code'),template);
  assert.deepEqual(out,[]);
  const input = prepare([{code:'LEAK99'},{}],make(allow('/raw/code')));
  input.evidence.add('splunk:2',{index:'ace',_raw:['malformed','{"pwd":"LEAK99"}']},()=>{});
  assert.deepEqual(sanitized(input).evidence,[]);
});
test('SEC-03 unverified, conflicting, and RAW_LIMIT payloads are never consulted by sanitization', () => {
  const rows = ['test-tx','other',undefined,'test-tx'].map((global_transaction_id,i)=>({
    index:'api',global_transaction_id,
    _raw:JSON.stringify(i===0 ? {code:'LEAK99'} : {pwd:'LEAK99',other:i===3?'x'.repeat(270000):''}),
  }));
  const input = { ...prepare([],make(allow('/raw/code'))),
    ...buildTransactionContext(rows,'test-tx',{ SPLUNK_INDEX_APIC:'api', SPLUNK_INDEX_ACE:'ace' }) };
  const c = sanitized(input);
  const clean = sanitized({...input,...buildTransactionContext(rows.slice(0,3),'test-tx',
    { SPLUNK_INDEX_APIC:'api', SPLUNK_INDEX_ACE:'ace' })});
  assert.equal(clean.evidence[0]?.facts[0]?.value,'LEAK99');
  assert.deepEqual(c.evidence,[]);
  assert.equal(c.sanitizationReport.detailsWithheld,true);
  assert.ok(c.sanitizationReport.warnings.includes('RAW_LIMIT'));
});
test('header rules accept configured mixed case, with mandatory deny before release', () => {
  const out = facts([{ headers:{'Content-Type':'OK','Client-Assertion':'LEAK99'} }],nested('/raw/headers','headers'),
    allow('/raw/headers/CONTENT-Type','headers',['OK']),allow('/raw/headers/client-assertion','headers'));
  assert.deepEqual(out.map(f=>f.value),['OK']);
});
test('shared nodes span discovery, release and validation; template work cannot restart the budget', () => {
  const p = make(template);
  const b = new Budget(p,{ nodes:2 });
  const d = new Dispatcher(p,b,[]);
  const list:Fact[] = [];
  try {
    d.collect({message:'Account 1234 was not found'},'/raw','json',list);
    assert.equal(b.nodes,2);
    assert.throws(()=>d.enforce(new Map([[list,'splunk:1']])),RangeError);
    assert.ok(b.exhausted);
    assert.deepEqual(list,[]);
  } finally { d.clear(); }
});
test('non-standard legacy credential keys still defeat explicit release and cross-field aliasing', () => {
  assert.deepEqual(facts([{mySecretField:'LEAK99',code:'LEAK99'}],allow('/raw/mySecretField'),allow('/raw/code')),[]);
});

test('SEC-09 local discovery failures withhold all candidates in either event order without logging values', async () => {
  const policy = make(allow('/raw/code'),template,pseudo('/raw/account'),nested('/raw/body'));
  const candidate = {code:'LEAK99', account:'ACCT555', message:'Account ACCT555 was not found'};
  const cases: [unknown,Limits][] = [
    [JSON.stringify({pwd:'LEAK99',padding:'x'.repeat(5000)}),{}],
    [{a:{b:{pwd:'LEAK99'}}},{depth:2}],
    [[1,2,3,4,5,{pwd:'LEAK99'}],{collection:5}],
    [JSON.stringify(JSON.stringify({pwd:'LEAK99'})),{layers:1}],
    ['{"pwd":"LEAK99"',{}], ['unsupported LEAK99',{}],
    ['<Error><pwd>LEAK99</Error>',{}], ['<!DOCTYPE x><x/>',{}],
    ['<x>'.repeat(20) + '</x>'.repeat(20),{}],
    ['x'.repeat(270000),{}],
  ];
  let logs = '';
  const logger = createLogger({config:{LOG_LEVEL:'trace',LOG_DESTINATION:'stdout'},stdout:s=>{logs+=s;}});
  assert.equal(sanitized(prepare([candidate],policy)).evidence[0]?.facts.length,3);
  for (const [body,limits] of cases) for (const rows of [[candidate,{body}],[{body},candidate]]) {
    const c = runWithLogContext(logger,()=>sanitized(prepare(rows,policy,limits)));
    assert.equal(c.sanitizationReport.discovery,'INCOMPLETE');
    assert.equal(c.sanitizationReport.detailsWithheld,true);
    assert.deepEqual(c.evidence,[]);
    assert.equal(c.timeline.length,2);
    assert.equal(c.timeline[0]?.latency[0]?.durationMs,11);
    assert.deepEqual(c.timeline[0]?.observations[0]?.candidates,[201]);
    assert.doesNotMatch(JSON.stringify(c),/LEAK99|ACCT555/);
  }
  await logger.close();
  assert.match(logs,/SANITIZATION_FINISHED/);
  assert.doesNotMatch(logs,/LEAK99|ACCT555/);
  assert.deepEqual(sanitizeTransaction(prepare([candidate],policy,{nodes:1})),{status:'BLOCKED',reason:'LIMIT'});
});

test('SEC-09 error-details successful event without raw retains timeline and sibling facts', () => {
  const common = {index:'api',global_transaction_id:'test-tx'};
  const c = sanitized({...prepare([],make(allow('/raw/code'))),...buildTransactionContext([
    {...common,status_code:200},{...common,status_code:500,_raw:'{"code":"LEAK99"}'},
  ],'test-tx',{SPLUNK_INDEX_APIC:'api',SPLUNK_INDEX_ACE:'ace'},'error-details')});
  assert.equal(c.timeline.length,2);
  assert.equal(c.sanitizationReport.discovery,'COMPLETE');
  assert.equal(c.sanitizationReport.detailsWithheld,false);
  assert.equal(c.evidence[0]?.facts[0]?.value,'LEAK99');
});

test('SEC-10 APIC representations discover credentials and retain only approved repeated headers in order', () => {
  for (const field of ['request_http_headers','response_http_headers','backend_request_headers','backend_response_headers']) {
    const path = '/raw/'+field;
    const policy = make(allow('/raw/code'),nested(path,'headers'),nested(path+'/accept','structure','headers'),
      allow(path+'/accept/[]','headers',['OK','NEXT']),pseudo(path+'/x-ibm-client-id','headers'));
    for (const value of [
      [{'X-IBM-Client-Id':'LEAK99'},{Accept:'OK'},{ACCEPT:'NEXT'}],
      [{name:'X-IBM-Client-Secret',value:'LEAK99'},{name:'accept',value:'OK'},{name:'Accept',value:'NEXT'}],
      {Authorization:'Bearer LEAK99',accept:['OK','NEXT']},
      'X-IBM-Client-Secret: LEAK99\r\nAccept: OK\r\naccept: NEXT',
    ]) {
      const c = sanitized(prepare([{[field]:value},{code:'LEAK99'}],policy));
      assert.equal(c.sanitizationReport.discovery,'COMPLETE');
      assert.deepEqual(c.evidence.flatMap(e=>e.facts.map(f=>f.value)),['OK','NEXT']);
    }
  }
});
test('SEC-10 malformed APIC entries before or after credentials never leave a partial registry usable', () => {
  const credential = {'X-IBM-Client-Secret':'LEAK99'};
  for (const bad of [null,{}, {name:'Authorization'}, {value:'LEAK99'}, {name:'A',value:'B',extra:'x'}, {A:'ok\r\nX: bad'}, {A:42}]) {
    for (const headers of [[credential,bad],[bad,credential]]) {
      const c = sanitized(prepare([{code:'LEAK99'},{request_http_headers:headers}],make(allow('/raw/code'))));
      assert.equal(c.sanitizationReport.discovery,'INCOMPLETE');
      assert.deepEqual(c.evidence,[]);
    }
  }
});

test('SEC-10 ACE expanded XML names preserve provenance, isolate collisions and protect qualified credentials', () => {
  const rootPath = '/raw/body/XMLNSC';
  const path = rootPath+'/{urn%3Asynthetic%3Ageneric}GenericError';
  const policy = make(nested('/raw/body','xml'),nested(rootPath,'structure','xml'),nested(path,'structure','xml'),
    nested(rootPath+'/{urn%3Aother}GenericError','structure','xml'),
    allow(path+'/code','xml',['DEMO001']),allow('/raw/code'));
  const doc = (uri:string,content:string,attr='') => '<XMLNSC xmlns:n="'+uri+'" xmlns:o="urn:other">'+
    '<o:GenericError><code>DEMO001</code></o:GenericError><n:GenericError '+attr+'><code>DEMO001</code>'+
    content+'</n:GenericError></XMLNSC>';
  for (const [content,attr] of [['<n:pwd>LEAK99</n:pwd>',''],['','n:pwd="LEAK99"']]) {
    const c = sanitized(prepare([{code:'LEAK99'},{body:doc('urn:synthetic:generic',content!,attr)}],policy));
    assert.equal(c.sanitizationReport.discovery,'COMPLETE');
    assert.deepEqual(c.evidence.flatMap(e=>e.facts.map(f=>[f.path,f.format,f.value])),[[path+'/code','xml','DEMO001']]);
  }
  for (const uri of ['urn:spoof','urn:synthetic:Generic','http://www.w3.org/2001/XInclude']) {
    const c = sanitized(prepare([{code:'LEAK99'},{body:doc(uri,'')}],policy));
    assert.equal(c.sanitizationReport.discovery,'INCOMPLETE');
    assert.deepEqual(c.evidence,[]);
  }
});

test('SEC-13 strict policy keys, bounded collections and decoder defaults survive Zod migration', () => {
  assert.equal(policySchema.safeParse({...base,extra:true}).success,false);
  assert.equal(policySchema.safeParse({...base,transactionRules:Array(129).fill(root)}).success,false);
  assert.equal(policySchema.safeParse({...base,transactionRules:[allow('/raw/code','json',Array(65).fill('OK'))]}).success,false);
  assert.equal(new Budget(base).limits.layers,3);
  assert.throws(()=>new Budget(base,{layers:7}));
});

const apicBodyFields = ['request_body','response_body','backend_request_body','backend_response_body'];

test('WP4.2 empty APIC bodies preserve independent approved facts with and without decoder rules', () => {
  const empty = Object.fromEntries(apicBodyFields.map(field => [field,'']));
  for (const rules of [[],apicBodyFields.map(field => nested('/raw/'+field,'json'))]) {
    const policy = make(allow('/raw/code'),...rules);
    const c = sanitized(prepare([empty,{code:'LEAK99'}],policy));
    assert.equal(c.sanitizationReport.discovery,'COMPLETE');
    assert.equal(c.sanitizationReport.detailsWithheld,false);
    assert.deepEqual(c.evidence.flatMap(e=>e.facts.map(f=>f.value)),['LEAK99']);
    const protectedResult = sanitized(prepare([{...empty,pwd:'LEAK99'},{code:'LEAK99'}],policy));
    assert.equal(protectedResult.sanitizationReport.discovery,'COMPLETE');
    assert.deepEqual(protectedResult.evidence,[]);
  }
});

test('WP4.2 non-empty invalid APIC bodies and unrelated empty fields still withhold evidence', () => {
  const policy = make(allow('/raw/code'));
  const candidate = {code:'LEAK99'};
  const cases = apicBodyFields.flatMap(field =>
    [' ', 'unsupported', '{"pwd":', '<broken>', 'x'.repeat(5000)].map(value => [{[field]:value},candidate]));
  for (const rows of [...cases,[{other_body:''},candidate],[{nested:{request_body:''}},candidate],
    [candidate,{request_body:''}]]) { // prepare assigns the second event to ACE.
    const c = sanitized(prepare(rows,policy));
    assert.equal(c.sanitizationReport.discovery,'INCOMPLETE');
    assert.equal(c.sanitizationReport.detailsWithheld,true);
    assert.deepEqual(c.evidence,[]);
  }
});
