import {beginFinalAnalysis} from '../src/llm/private-analysis.js';
import {loadPolicy} from '../src/sanitization/policy.js';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {Session} from 'node:inspector/promises';
import {Analyzer} from '../src/analyzer.js';
import {readConfig} from '../src/config.js';
import {apicAuthConfig,mockApicAuthentication} from './apic-fixtures.js';

const endpoint='https://vertex.example/connectors/synthetic';
function fixture(status:number,mode='test',local=false,missingIdentity=false) {
  const id='synthetic-global-'+status;
  const config=readConfig({...apicAuthConfig,SERVER_API_KEY:'synthetic-server-key-123456',
    APIC_PLATFORM_URL:'https://analytics.example',APIC_ANALYTICS_SERVICE:'analytics',APIC_ORG:'dev',APIC_CATALOG:'internal',
    APIC_SPEC_URL_TEMPLATE:'https://management.example/spec/{apiId}',SPLUNK_HOSTNAME:'https://splunk.example',
    SPLUNK_TOKEN:'synthetic-splunk-token',SPLUNK_INDEX_APIC:'api',SPLUNK_INDEX_ACE:'ace',
    APIC_TRANSACTION_FIELD:local?'transaction_id':'global_transaction_id',LOG_HTTP_BODY:'none',
    LLM_MODE:mode,LLM_URL:endpoint,LLM_ALLOWED_URL:endpoint,LLM_API_KEY:'Custom synthetic-vertex-key'});
  const sent:string[]=[];
  const analyzer=new Analyzer(config,mockApicAuthentication(async(url,init)=>{
    if(String(url)===endpoint) {
      const {files}=JSON.parse(String(init!.body));
      sent.push(files.map((f:{data:string})=>Buffer.from(f.data,'base64').toString()).join('\n'));
      return Response.json({success:true,response:JSON.stringify({summary:'Gateway error',probableCause:'Possible upstream fault.',
        confidence:'low',evidence:[{ref:'splunk:1',explanation:'Gateway observation.'}],
        nextSteps:['Review dependencies.'],missingInformation:[]})});
    }
    if(new URL(String(url)).hostname==='splunk.example') return Response.json({results:[{
      index:'api',api_ref:missingIdentity?undefined:'demo:v1',global_transaction_id:id,transaction_id:'synthetic-local',
      status_code:status,_raw:JSON.stringify({password:'PRIVATE_SECRET'})}]});
    return Response.json({},{status:503});
  }));
  return {config,sent,run:()=>analyzer.analyzeTransaction({transaction_id:local?'synthetic-local':id})};
}

// Measure the real functions without injecting a replacement analysis or transport authorization.
async function measure(local:boolean) {
  const session=new Session();
  session.connect();
  try {
    await session.post('Profiler.enable');
    await session.post('Profiler.startPreciseCoverage',{callCount:true,detailed:false});
    const f=fixture(500,'test',local);
    const report=await f.run();
    const {result}=await session.post('Profiler.takePreciseCoverage');
    const counts:Record<string,number>={};
    for(const script of result.filter(s=>s.url.includes('/src/analysis/')))
      for(const fn of script.functions)
        if(['normalizeInternal','analyzeTransaction','localValidation','accountMismatch'].includes(fn.functionName))
          counts[fn.functionName]=(counts[fn.functionName]??0)+fn.ranges[0]!.count;
    return {counts,report,sent:f.sent};
  } finally { session.disconnect(); }
}

function baseline(status:number) {
  return ['### FAILURE_OBSERVED','- APIC_TRANSACTION HTTP '+status+' (splunk:1)',
    '- UNKNOWN (splunk:1, LOW)','- GENERAL_ERROR_ANALYSIS',
    '- Contract validation '+(status===400?'INSUFFICIENT_INFORMATION':'NOT_EVALUATED')].join('\n');
}

test('WP7.4 runs each final operation once plus independent local bridge verification',async()=>{
  for(const local of [false,true]) {
    const {counts,report,sent}=await measure(local);
    assert.deepEqual(counts,{normalizeInternal:local?2:1,analyzeTransaction:1,localValidation:1,accountMismatch:1});
    assert.equal(sent.length,1);
    assert.doesNotMatch(sent[0]!,/PRIVATE_SECRET|synthetic-global|synthetic-local/);
    assert.equal(report.analysis.split('\n\n')[0],baseline(500));
    assert.match(report.analysis,/Supplementary LLM recommendations/);
  }
});

test('WP7.4 optional Analytics outage preserves confirmed findings even with LLM disabled',async()=>{
  const f=fixture(500,'disabled',false,true);
  const result=await f.run();
  assert.equal(result.analysis,baseline(500));
  assert.ok(result.warnings.includes('ANALYTICS_UNAVAILABLE'));
  assert.equal(f.sent.length,0);
});

test('WP7.4 concurrent optional Swagger failure and server error keep independent reports and projections',async()=>{
  const a=fixture(400),b=fixture(500);
  const [first,second]=await Promise.all([a.run(),b.run()]);
  assert.ok(first.warnings.includes('SWAGGER_UNAVAILABLE'));
  assert.equal(first.analysis.split('\n\n')[0],baseline(400));
  assert.equal(second.analysis.split('\n\n')[0],baseline(500));
  assert.match(a.sent[0]!,/"status":400/);
  assert.doesNotMatch(a.sent[0]!,/"status":500/);
  assert.match(b.sent[0]!,/"status":500/);
  assert.doesNotMatch(b.sent[0]!,/"status":400/);
});

test('WP7.4 original private findings survive a blocked disclosure without allowing mutation or replay',async()=>{
  const {config}=fixture(500);
  let calls=0;
  const id='synthetic-global-500';
  const text=JSON.stringify({results:[{index:'api',global_transaction_id:id,status_code:500,
    _raw:JSON.stringify({password:'diagnostic',request_body:JSON.stringify({accountId:'PRIVATE_ACCOUNT_A'}),
      backend_request_body:{accountId:'PRIVATE_ACCOUNT_B'}})}]});
  const state=beginFinalAnalysis(config,loadPolicy(),{SPLUNK_INDEX_APIC:'api',SPLUNK_INDEX_ACE:'ace'},
    text,id,[],async()=>{ calls++; throw Error('Unexpected transport'); });
  assert.throws(()=>Object.assign(state.analysis,{outcome:'fabricated'}));
  const result=await state.finish();
  assert.equal(result.mismatch,true);
  assert.throws(()=>Object.assign(result.validation,{status:'PASSED'}));
  await assert.rejects(state.finish('{}'));
  await assert.rejects(result.enrich());
  await assert.rejects(result.enrich());
  assert.equal(calls,0);
});
