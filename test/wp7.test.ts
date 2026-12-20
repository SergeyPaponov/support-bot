import { runWithLogContext } from '../src/observability/context.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { Analyzer } from '../src/analyzer.js';
import { createApp } from '../src/app.js';
import { readConfig } from '../src/config.js';
import { apicAuthConfig, mockApicAuthentication } from './apic-fixtures.js';
import { captureLogs } from './operational-fixtures.js';

const config = readConfig({
  LOG_DESTINATION:'stdout', SERVER_API_KEY:'synthetic-transaction-only-server-key',
  APIC_PLATFORM_URL:'https://analytics.example', APIC_ANALYTICS_SERVICE:'analytics',
  APIC_ORG:'dev', APIC_CATALOG:'internal', ...apicAuthConfig,
  APIC_SPEC_URL_TEMPLATE:'https://management.example/api/catalogs/{org}/{catalog}/apis/{apiId}/document',
  SPLUNK_HOSTNAME:'https://splunk.example', SPLUNK_TOKEN:'synthetic-private-token',
  SPLUNK_INDEX_APIC:'api', SPLUNK_INDEX_ACE:'ace',
  LLM_URL:'https://llm.example/completions', LLM_API_KEY:'synthetic-llm-secret', LLM_MODEL:'mock',
});
const now = new Date('2026-11-19T12:34:56.789Z');
const request = {transaction_id:'global-1'};
const api = {index:'api',global_transaction_id:'global-1',api_ref:'demo:v1',status_code:500,
  transaction_id:'api-10',_raw:JSON.stringify({password:'PRIVATE',errorCode:'DEMO_TEST'})};
const rule = {source:'APIC',eventType:'APIC_TRANSACTION',path:'/raw/errorCode',format:'json',code:'DEMO_TEST',
  category:'REQUEST_VALIDATION',contractRelevant:true};
const spec = {openapi:'3.0.1',info:{'x-ibm-name':'demo',version:'v1'},
  paths:{'/submit':{post:{requestBody:{content:{'application/json':{schema:{type:'object',
    properties:{accountId:{type:'string',maxLength:3}}}}}}}}}};
function fixture(rows: unknown[], options: {status?:number; timeout?:boolean; analytics?:unknown[];
  local?:boolean; listId?:string; analyticsStatus?:number; managementStatus?:number; rules?:unknown; extra?:Record<string,unknown[]>}={}) {
  const calls:string[] = [], forms:URLSearchParams[] = [];
  const analyzer = new Analyzer(options.local ? {...config,APIC_TRANSACTION_FIELD:"transaction_id"} : config,mockApicAuthentication(async(url,init)=>{
    const host = new URL(String(url)).hostname;
    calls.push(host);
    if (host==='splunk.example') {
      if (options.timeout) throw new DOMException('PRIVATE','TimeoutError');
      const form = init!.body as URLSearchParams;
      forms.push(form);
      const id = form.get('search')!.split('"')[1]!;
      const batch = id===request.transaction_id ? rows : options.extra?.[id] ?? [];
      return Response.json({results:batch},{status:options.status ?? 200});
    }
    if (host==='analytics.example') return Response.json({total:options.analytics?.length ?? 0,events:options.analytics ?? []},
      {status:options.analyticsStatus ?? 200});
    if (host==='management.example' && options.listId==='') return Response.json({total_results:0,results:[]});
    if (host==='management.example' && options.listId && !String(url).endsWith('/document'))
      return Response.json({total_results:1,results:[{name:'demo',version:'v1',id:options.listId}]});
    if (host==='management.example') return Response.json(spec,{status:options.managementStatus ?? 200});
    throw new Error('Unexpected outbound request');
  }),()=>now,{diagnosticRules:options.rules});
  return {calls,forms,analyzer,run:()=>analyzer.analyzeTransaction(request)};
}

test('WP7 REST follows explicit APIC, common and ACE links, keeps successful steps and never contacts LLM',async()=>{
  const f = fixture([{...api,global_transaction_id:undefined,_raw:JSON.stringify({
    request_http_headers:[{'X-Global-Transaction-ID':'global-1'},{'common-transaction-id':'bridge'}],password:'PRIVATE'})}],
    {extra:{bridge:[{index:'ace',step:'Request',status_code:200,'common-transaction-id':'bridge',ace_transaction_id:'local'}],
      local:[{index:'ace',step:'FromProvider',status_code:500,ace_transaction_id:'local',_raw:'{"errorMessage":"PRIVATE"}'}]}});
  const server = createApp(config,f.analyzer,{logger:captureLogs().logger}).listen(0,'127.0.0.1');
  await once(server,'listening');
  try {
    const address = server.address(); assert.ok(address && typeof address!=='string');
    const post = (body:unknown)=>fetch('http://127.0.0.1:'+address.port+'/api/analyze',{method:'POST',
      headers:{authorization:'Bearer '+config.SERVER_API_KEY,'content-type':'application/json'},body:JSON.stringify(body)});
    assert.equal((await post({...request,raw:true})).status,400);
    assert.equal(f.calls.length,0);
    const res = await post(request);
    assert.equal(res.status,200);
    const data = await res.json();
    assert.deepEqual(Object.keys(data).sort(),['analysis','apiId','sources','transactionId','warnings']);
    assert.equal(data.transactionId,'global-1');
    assert.equal(data.sources.splunk,3);
    assert.match(data.analysis,/ACE_REQUEST HTTP 200/);
    assert.match(data.analysis,/PROVIDER_RESPONSE HTTP 500/);
    assert.doesNotMatch(JSON.stringify(data),/PRIVATE|bridge|local/);
    assert.ok(data.warnings.includes('LLM_RELEASE_PENDING'));
    assert.deepEqual(f.calls,Array(3).fill('splunk.example'));
    for (const form of f.forms) {
      assert.equal(Number(form.get('latest_time')),now.getTime()/1000);
      assert.equal(Number(form.get('latest_time'))-Number(form.get('earliest_time')),14*86400);
      assert.match(form.get('search')!,/eval _raw = if/);
    }
  } finally { await new Promise<void>(resolve=>server.close(()=>resolve())); }
});

test('WP7 validates original APIC HTTP 400 evidence with Management, no raw business values returned',async()=>{
  const f = fixture([{...api,status_code:400,request_method:'POST',_raw:JSON.stringify({
    errorCode:'DEMO_TEST',request_body:'{"accountId":"PRIVATE"}',operation_path:'/submit',
    request_http_headers:[{'Content-Type':'application/json; charset=utf-8'}]})}],{rules:[rule]});
  const result = await f.run();
  assert.match(result.analysis,/HTTP 400/);
  assert.match(result.analysis,/REQUEST_VALIDATION/);
  assert.match(result.analysis,/Failed maxLength/);
  assert.doesNotMatch(JSON.stringify(result),/PRIVATE|DEMO_TEST/);
  assert.deepEqual(f.calls,['splunk.example','management.example']);
});

test('WP7 successful empty searches alone establish absence',async()=>{
  const f = fixture([]);
  await assert.rejects(f.run(),{status:404,code:'TRANSACTION_NOT_FOUND'});
  assert.deepEqual(f.calls,['splunk.example','analytics.example']);
  await assert.rejects(fixture([],{analyticsStatus:503}).run(),{code:'ANALYTICS_UNAVAILABLE',status:502});
  await assert.rejects(fixture([{index:'ace',step:'Request'}]).run(),{code:'CHAIN_INCOMPLETE',status:422});
});
test('WP7 Splunk errors stop before enrichment',async()=>{
  for (const [options,code] of [[{status:401},'SPLUNK_UNAUTHORIZED'],[{status:503},'SPLUNK_SERVER_ERROR'],
    [{timeout:true},'SPLUNK_TIMEOUT'],[{status:206},'SPLUNK_INCOMPLETE']] as const) {
    const f = fixture([],options);
    await assert.rejects(f.run(),{code,status:502});
    assert.deepEqual(f.calls,['splunk.example']);
  }
});
test('WP7 enriches missing API detail, reports incomplete chain and preserves source counts',async()=>{
  const f = fixture([{...api,_raw:undefined,is_error:1}],{analytics:[{event:{...api,datetime:now.toISOString(),errorCode:'DEMO_TEST'}}]});
  const r = await f.run();
  assert.ok(r.warnings.includes('CHAIN_INCOMPLETE'));
  assert.deepEqual(r.sources,{splunk:1,apiConnect:1,specification:'Not required'});
  assert.deepEqual(f.calls,['splunk.example','analytics.example']);
});
test('WP7 rejects conflicting links and avoids double counting overlapping results',async()=>{
  const row = {...api,common_transaction_id:'shared'};
  const f = fixture([row],{extra:{shared:[row,{index:'ace',global_transaction_id:'different',common_transaction_id:'shared'},
    {index:'ace',common_transaction_id:'shared',status_code:401}]}});
  const r = await f.run();
  assert.ok(r.warnings.includes('CORRELATION_CONFLICT'));
  assert.equal(r.analysis.match(/HTTP 500/g)?.length,1);
  assert.doesNotMatch(r.analysis,/401/);
});
test('WP7 required Swagger failure stops analysis, optional failure is explicit',async()=>{
  const row = {...api,status_code:400};
  await assert.rejects(fixture([row],{rules:[rule],managementStatus:404}).run(),{code:'SWAGGER_UNAVAILABLE',status:502});
  const r = await fixture([row],{managementStatus:503}).run();
  assert.ok(r.warnings.includes('SWAGGER_UNAVAILABLE'));
});
test('WP7 processing limits and deterministic failures remain distinct, neither can send data',async()=>{
  for (const [f,code] of [[fixture([{...api,_raw:'x'.repeat(262145)}]),'INTERNAL_ANALYSIS_BLOCKED'],
    [fixture([api],{rules:[{}]}),'ANALYSIS_FAILED']] as const) {
    await assert.rejects(f.run(),{code});
    assert.deepEqual(f.calls,['splunk.example']);
  }
});

test('WP7 partial Analytics cannot establish absence, Analytics evidence keeps its own reference',async()=>{
  await assert.rejects(fixture([],{analyticsStatus:206}).run(),{code:'ANALYTICS_UNAVAILABLE'});
  const f = fixture([],{analytics:[{global_transaction_id:request.transaction_id,datetime:now.toISOString(),
    status_code:500,api_ref:'demo:v1'}]});
  const result = await f.run();
  assert.equal(result.sources.splunk,0);
  assert.match(result.analysis,/HTTP 500 \(apic:1\)/);
  assert.doesNotMatch(result.analysis,/splunk:/);
});
async function expectWithheld(f:ReturnType<typeof fixture>) {
  const result=await f.run();
  assert.equal(result.apiId,'UNKNOWN');
  assert.ok(result.warnings.includes('IDENTITY_WITHHELD'));
  assert.match(result.analysis,/Contract validation/);
  assert.doesNotMatch(JSON.stringify(result),/PRIVATE|synthetic-llm-secret|A-1|password|Bearer demo/);
}

test('WP7 required contract with an unsafe selector retains diagnosis and logs only safe diagnostics',async()=>{
  const logs=captureLogs();
  const f=fixture([{...api,status_code:400,_raw:JSON.stringify({password:'demo',errorCode:'DEMO_TEST'})}],{rules:[rule]});
  const result=await runWithLogContext(logs.logger,f.run);
  assert.equal(result.apiId,'UNKNOWN');
  assert.match(result.analysis,/REQUEST_VALIDATION/);
  assert.ok(result.warnings.includes('SWAGGER_UNAVAILABLE'));
  assert.deepEqual(f.calls,['splunk.example']);
  const diagnostics=logs.allRecords().filter(r=>r.event==='DIAGNOSTIC');
  assert.match(JSON.stringify(diagnostics),/IDENTITY_SELECTOR_WITHHELD/);
  assert.match(JSON.stringify(diagnostics),/identityDisclosure/);
  assert.doesNotMatch(JSON.stringify(diagnostics),/password|demo|DEMO_TEST|synthetic-private-token/);
});

test('WP7 unresolved Management lookup does not discard the diagnosis or request a document',async()=>{
  const f=fixture([{...api,api_ref:undefined,api_name:'demo',api_version:'v1',status_code:400}],
    {rules:[rule],listId:''});
  const result=await f.run();
  assert.equal(result.apiId,'UNKNOWN');
  assert.ok(result.warnings.includes('API_IDENTITY_UNRESOLVED'));
  assert.match(result.analysis,/REQUEST_VALIDATION/);
  assert.deepEqual(f.calls,['splunk.example','management.example']);
});

test('WP7 rejects credential collisions before returning or forwarding API identity',async()=>{
  for (const secret of ['A-1',config.LLM_API_KEY]) {
    const f = fixture([{...api,api_ref:secret+':v1',status_code:400,_raw:'{"password":"A-1"}'}]);
    await expectWithheld(f);
    assert.deepEqual(f.calls,['splunk.example']);
  }
});
test('WP7 typed payments API version remains usable unless independently protected',async()=>{
  const event = {global_transaction_id:request.transaction_id,datetime:now.toISOString(),
    status_code:500,api_ref:'payments:1.0'};
  assert.equal((await fixture([],{analytics:[event]}).run()).apiId,'payments:1.0');
  await expectWithheld(fixture([],{analytics:[{...event,password:'1.0'}]}));
});

test('WP7 identity cannot be released from partial, malformed or opaque evidence',async()=>{
  for (const raw of ['opaque','{"unfinished":','{"request_body":"opaque"}','{"request_body":"{broken"}',
    '{"nested":{"password":["demo"]}}','{"request_http_headers":[{"Authorization":"Bearer demo"}]}']) {
    const f = fixture([{...api,status_code:400,_raw:raw}]);
    await expectWithheld(f);
    assert.ok(!f.calls.includes('management.example'));
  }
});
test('WP7 every Management selector and resolved ID is screened before use',async()=>{
  for (const value of ['dev','internal','demo','v1','orgalias','catalogalias']) {
    const f = fixture([{...api,status_code:400,org_name:'dev',org_id:'orgalias',catalog_name:'internal',
      catalog_id:'catalogalias',_raw:JSON.stringify({password:value})}]);
    await expectWithheld(f);
    assert.deepEqual(f.calls,['splunk.example']);
  }
  const f = fixture([{...api,api_ref:undefined,api_name:'demo',api_version:'v1',status_code:400}],
    {listId:'PRIVATE'});
  await expectWithheld(f);
  assert.deepEqual(f.calls,['splunk.example','management.example']);
});
test('WP7 enrichment considers all confirmed steps and avoids complete chains',async()=>{
  const success = {...api,status_code:200,_raw:undefined,is_error:0};
  const ace = {index:'ace',global_transaction_id:request.transaction_id,step:'Response',status_code:500};
  for (const rows of [[{...success,api_ref:undefined}],[success,ace],[ace]]) {
    const f = fixture(rows);
    const r = await f.run();
    assert.equal(r.apiId,'UNKNOWN');
    if (rows.some(row=>row===ace)) assert.match(r.analysis,/HTTP 500/);
    assert.deepEqual(f.calls,['splunk.example','analytics.example']);
  }
  const f = fixture([success,{...ace,_raw:'{"errorCode":"DEMO_ERR"}'}]);
  assert.match((await f.run()).analysis,/HTTP 500/);
  assert.deepEqual(f.calls,['splunk.example']);
});
test('WP7 local APIC transaction_id anchors only its own domain and an observed global bridge',async()=>{
  const local = {transaction_id:request.transaction_id,datetime:now.toISOString(),status_code:500,api_ref:'demo:v1'};
  const unrelated = {index:'ace',global_transaction_id:request.transaction_id,status_code:401,_raw:'{}'};
  const a = await fixture([unrelated],{local:true,analytics:[local]}).run();
  assert.match(a.analysis,/HTTP 500/);
  assert.doesNotMatch(a.analysis,/401/);
  const b = await fixture([],{local:true,analytics:[{...local,global_transaction_id:'global-other'}],
    extra:{'global-other':[{...unrelated,global_transaction_id:'global-other',step:'Response'}]}}).run();
  assert.match(b.analysis,/ACE_RESPONSE HTTP 401/);
  await assert.rejects(fixture([],{local:true,analytics:['one','two'].map(global_transaction_id=>
    ({...local,global_transaction_id}))}).run(),{code:'CHAIN_INCOMPLETE'});
  await assert.rejects(fixture([{index:'api',transaction_id:request.transaction_id}]).run(),{code:'CHAIN_INCOMPLETE'});
});
test('WP7 overlapping searches preserve multiplicity and physical events across reordered fields',async()=>{
  const row = {...api,common_transaction_id:'shared',caller:['one','two']};
  const reverse = {...row,caller:['two','one']};
  const f = fixture([row,row],{extra:{shared:[reverse,reverse]}});
  assert.equal((await f.run()).sources.splunk,2);
  const physical = {...row,_cd:'3:15',_bkt:'bucket-1'};
  const g = fixture([physical],{extra:{shared:[{...physical,caller:reverse.caller},{...physical,_cd:'3:16'}]}});
  assert.equal((await g.run()).sources.splunk,2);
});

test('WP7 invalid or identical Splunk indices fail before any upstream call',async()=>{
  for (const change of [{SPLUNK_TOKEN:undefined},{SPLUNK_INDEX_ACE:'api'},{SPLUNK_INDEX_APIC:undefined},
    {SPLUNK_HOSTNAME:undefined}]) {
    let calls = 0;
    const analyzer = new Analyzer({...config,...change},async()=>{calls++; throw new Error();});
    await assert.rejects(analyzer.analyzeTransaction(request),{code:'SPLUNK_CONFIG'});
    assert.equal(calls,0);
  }
});

test('WP7 projected latency secrets protect Management selectors even without raw duplicates',async()=>{
  for (const password of ['demo','v1','dev','internal','alias']) {
    const f = fixture([{...api,status_code:400,org_name:'dev',org_id:'alias',latency_info:{password}}]);
    await expectWithheld(f);
    assert.deepEqual(f.calls,['splunk.example']);
  }
  const valid = fixture([{...api,latency_info:{password:'unrelated'}}]);
  assert.equal((await valid.run()).apiId,'demo:v1');
});

test('WP7 same physical coordinate retains new and conflicting observations once each',async()=>{
  const row = {...api,common_transaction_id:'shared',_cd:'3:15',_bkt:'bucket-1'};
  const detail = {...row,error_message:'additional'};
  const conflict = {...row,status_code:400};
  const f = fixture([row],{extra:{shared:[detail,conflict]}});
  assert.equal((await f.run()).sources.splunk,3);
  assert.equal((await fixture([row,row]).run()).sources.splunk,1);
  const g = fixture([row],{extra:{shared:[{...row,_raw:'{"password":"demo"}'}]}});
  await expectWithheld(g);
});

test('WP7 projected identifiers and credential-shaped references cannot authorize themselves',async()=>{
  for (const fields of [{transaction_id:'demo'},{api_ref:'password:v1'},{uri_path:'/x?password=demo'}]) {
    const f = fixture([{...api,status_code:400,...fields}]);
    await expectWithheld(f);
    assert.deepEqual(f.calls,['splunk.example']);
  }
});
