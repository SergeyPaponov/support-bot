import './synthetic-connector.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createPrivateAnalysis } from '../src/llm/private-analysis.js';
import { Registry } from '../src/sanitization/protected-values.js';
import { Budget } from '../src/sanitization/formats.js';
import { loadPolicy } from '../src/sanitization/policy.js';
import { Dispatcher } from '../src/sanitization/transaction-policy.js';
import { requestApicText, withApicCredentials } from '../src/apic-auth.js';
import { runWithLogContext } from '../src/observability/context.js';
import { createLogger } from '../src/logger.js';
import { checkWire, serializeRequest } from '../src/llm/outbound-security-gate.js';
import type { Documents } from '../src/llm/context-builder.js';

const policy=loadPolicy();
const server={LOG_ADDITIONAL_SENSITIVE_FIELDS:'',LLM_URL:'https://llm.example/complete',
  LLM_API_KEY:'private-connector-key',SPLUNK_TOKEN:'private-splunk-key',UPSTREAM_TIMEOUT_MS:1000,LLM_MAX_RESPONSE_BYTES:2097152};
const mapping={SPLUNK_INDEX_APIC:'api',SPLUNK_INDEX_ACE:'ace'};
const prose=['Bearer in request header','Basic authentication is required','Bearer token is missing','Bearer authentication failed'];
function scenario(raw:object, config=server, reply:unknown={recommendations:['REVIEW_EVIDENCE']}) {
  const calls:string[]=[];
  const flow=createPrivateAnalysis({server:config,mapping,policy},async(_,init)=>{
    calls.push(String(init?.body));
    return Response.json({success:true,response:JSON.stringify(reply)});
  });
  const id='synthetic-tx';
  const text=JSON.stringify({results:[{index:'api',global_transaction_id:id,status_code:500,_raw:JSON.stringify(raw)}]});
  return {calls,async run(){return flow.send(flow.prepare(await flow.analyze(text,id)));}};
}

test('WP7.1 natural language permits static recommendations while actual short credentials block before transport',async()=>{
  const clean=scenario({note:prose[0]});
  assert.match(await clean.run(),/Review the available observations/);
  assert.equal(clean.calls.length,1);
  const unsafe=scenario({note:prose[0],request_http_headers:[{name:'Authorization',value:'Bearer in'}]});
  await assert.rejects(unsafe.run());
  assert.equal(unsafe.calls.length,0);
});

test('scheme references in prose never protect adjacent words',()=>{
  for (const message of prose) {
    const r=new Registry(new Budget(policy));
    r.discover(message);
    assert.equal(r.matches(message.split(' ')[1],true),false);
    assert.equal(r.containsProtected('Review the available observations and missing evidence.'),false);
  }
});

test('headers, authentication fields and serialized logs preserve short and encoded credentials',()=>{
  for (const [line,value] of [
    ['Authorization: Bearer synthetic-token-123','synthetic-token-123'],
    ['authorization: Bearer ab','ab'],['Proxy-Authorization: Basic dGVzdDp0ZXN0','dGVzdDp0ZXN0'],
    ['log {"AUTHORIZATION":"bEaReR A-1"}','A-1'],['Authorization: Bearer in','in'],
    ['Basic LEAK99','LEAK99'],['accessToken=Bearer abc+12','abc+12'],
  ] as const) {
    const r=new Registry(new Budget(policy));
    r.discover(line);
    assert.ok(r.matches(value,true));
    for (const encoded of [value,encodeURIComponent(value),...(['hex','base64','base64url'] as const)
      .map(format=>Buffer.from(value).toString(format))])
      assert.ok(r.containsProtected('prefix'+encoded+'suffix',true));
  }
  for (const raw of [
    {request_http_headers:[{name:'aUtHoRiZaTiOn',value:'Bearer ab'}]},
    {request_http_headers:JSON.stringify([{Authorization:'Bearer ab'}])},
    {request_http_headers:'Accept: application/json\r\nAuthorization: Bearer ab'},
    {request_body:'<root><Authorization>Bearer ab</Authorization></root>'},
    {request_body:JSON.stringify({Authorization:'Bearer ab'})},
    {accessToken:'Bearer ab'},
  ]) {
    const d=new Dispatcher(policy,new Budget(policy),[]);
    d.collectRaw(raw,'APIC',[]);
    assert.equal(d.incomplete,false);
    assert.ok(d.containsProtected('prefixabsuffix',true));
    d.clear();
  }
});

test('configured secrets and token provider credentials still block before transport',async()=>{
  for (const key of ['LLM_API_KEY','SPLUNK_TOKEN']) {
    const f=scenario({note:'ordinary'},{...server,[key]:'in'});
    await assert.rejects(f.run());
    assert.equal(f.calls.length,0);
  }
  await withApicCredentials(async()=>{
    await requestApicText({getAccessToken:async()=>'in',invalidateToken(){}},
      async()=>Response.json({}),'APIC','https://example.invalid/test',{},1000);
    const f=scenario({note:'ordinary'});
    await assert.rejects(f.run());
    assert.equal(f.calls.length,0);
  })();
});

test('the actual gate rejects leaks in the envelope and each decoded attachment',()=>{
  const docs:Documents=[{transaction:'transaction:1',discovery:'COMPLETE',
    timeline:[{id:'splunk:1',source:'APIC',step:'APIC_TRANSACTION',status:400,certainty:'CONFIRMED'}],
    details:[{event:'splunk:1',kind:'MESSAGE',value:'DiagnosticMarker'}],
    evidence:[],conclusions:[],findings:[],limitations:[]},
    {available:true,version:'OPENAPI_3',type:'object',scope:'SELECTED_CONSTRAINTS',constraints:[{field:'ContractMarker',required:true}]}];
  const body=serializeRequest(docs);
  assert.equal(checkWire(body,docs,()=>{}),body);
  for (const [secret,index] of [['mimeType',0],['DiagnosticMarker',1],['ContractMarker',2]] as const) {
    const r=new Registry(new Budget(policy));
    r.discover('Authorization: Bearer '+secret);
    let scanned='';
    assert.throws(()=>checkWire(body,docs,(text,typed)=>{
      if (r.containsProtected(text,typed)) { scanned=text; throw Error('protected'); }
    }),/protected/);
    assert.equal(scanned,index===0?body:JSON.stringify(docs[index-1]));
  }
});

test('response guard retains credentials until validation completes',async()=>{
  const reply={summary:'Review the failure.',probableCause:'The gateway rejected the request.',confidence:'low',
    evidence:[{ref:'splunk:1',explanation:'The gateway reported a server error.'}],nextSteps:[],missingInformation:[]};
  const raw={headers:{Authorization:'Bearer SyntheticMarker'}};
  await scenario(raw,server,reply).run();
  const f=scenario(raw,server,{...reply,summary:'Review SyntheticMarker now.'});
  await assert.rejects(f.run());
  assert.equal(f.calls.length,1);
});

test('debug discovery and rejection stages are bounded and contain no evidence',async()=>{
  for (const level of ['debug','info'] as const) {
    const lines:string[]=[];
    const logger=createLogger({config:{LOG_LEVEL:level,LOG_DESTINATION:'stdout'},
      stdout:line=>{lines.push(line);},stderr:line=>{lines.push(line);}});
    await runWithLogContext(logger,async()=>{
      await scenario({note:prose.join(' ')}).run();
      await assert.rejects(scenario({headers:{Authorization:'Bearer in'},password:'PrivateMarker99'}).run());
    });
    const text=lines.join('');
    assert.doesNotMatch(text,/PrivateMarker99|Bearer in|Basic authentication|UHJpdmF0ZU1hcmtlcjk5/);
    if (level==='debug') {
      assert.match(text,/SCHEME_WITHOUT_CONTEXT/);
      assert.match(text,/AUTH_CONTEXT_FOUND/);
      assert.match(text,/STATIC_RECOMMENDATIONS/);
    } else assert.doesNotMatch(text,/AUTH_CONTEXT_FOUND|SCHEME_WITHOUT_CONTEXT|STATIC_RECOMMENDATIONS/);
  }
});
