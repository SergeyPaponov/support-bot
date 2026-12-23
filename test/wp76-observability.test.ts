import {createPrivateAnalysis} from '../src/llm/private-analysis.js';
import {loadPolicy} from '../src/sanitization/policy.js';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,readFile,rm} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createLogger} from '../src/logger.js';
import {readConfig} from '../src/config.js';
import {requestText} from '../src/http.js';
import {ServiceError} from '../src/contracts.js';
import {Analyzer} from '../src/analyzer.js';
import {runWithLogContext,setTransactionContext} from '../src/observability/context.js';
import {readLoggingConfig} from '../src/observability/config.js';
import {traceFunction,startTask} from '../src/observability/tracing.js';
import {apicAuthConfig,mockApicAuthentication} from './apic-fixtures.js';

test('JSON remains default and invalid LOG_FORMAT fails without echoing its value',()=>{
  assert.equal(readLoggingConfig().LOG_FORMAT,'json');
  assert.throws(()=>readLoggingConfig({LOG_FORMAT:'PRIVATE'}),error=>error instanceof Error && !error.message.includes('PRIVATE'));
});

test('pretty console and JSON files share masked correlated events under concurrency',async()=>{
  const dir=await mkdtemp(join(tmpdir(),'wp76-'));
  const lines:string[]=[];
  const logger=createLogger({config:{LOG_FORMAT:'pretty',LOG_DESTINATION:'both',LOG_DIR:dir},
    stdout:s=>{lines.push(s);},knownSecrets:['PRIVATE_KEY']});
  try {
    await Promise.all([1,2].map(i=>runWithLogContext(logger,async()=>{
      const id='PRIVATE_TRANSACTION_'+i;
      setTransactionContext(id);
      await traceFunction('test','run',async()=>{
        const finish=startTask('test','run','DEMO');
        await Promise.resolve();
        logger.emit('info','DIAGNOSTIC',{module:'test',message:id+' PRIVATE_KEY\n\x1b[31m',
          password:'PRIVATE_PASSWORD',url:'https://example.invalid/path?token=PRIVATE_TOKEN&mode=safe'});
        finish('completed');
      })();
    })));
    await logger.flush();
    const json=await readFile(join(dir,'support-bot.log'),'utf8');
    const rows=json.trim().split('\n').map(s=>JSON.parse(s));
    assert.equal(rows.length,lines.length);
    assert.equal(new Set(rows.map(r=>r.requestId)).size,2);
    assert.doesNotMatch(json+lines.join(''),/PRIVATE_|\x1b/);
    assert.match(lines.join(''),/INFO\s+\[test\] diagnostic/);
    assert.match(lines.join(''),/example.invalid\/path/);
    rows.forEach((row,i)=>{
      assert.ok(lines[i]!.includes(row.requestId));
      assert.equal(lines[i]!.split('\n').length,2);
      assert.ok(row.spanId && row.parentSpanId);
    });
  } finally {await logger.close();await rm(dir,{force:true,recursive:true});}
});

test('private upstream preserves only safe original causes before application mapping',async()=>{
  const lines:string[]=[];
  const logger=createLogger({config:{LOG_DESTINATION:'stdout'},stdout:s=>{lines.push(s);}});
  await runWithLogContext(logger,async()=>{
    for (const code of ['CERT_HAS_EXPIRED','ETIMEDOUT','PRIVATE_CODE']) {
      await assert.rejects(requestText(async()=>{throw Object.assign(new Error('PRIVATE_BODY'),{code});},
        'API Connect','https://example.invalid/spec',{method:'GET'},100,{logResponseBody:false,
          sanitizeTransportError:()=>new ServiceError('UPSTREAM_UNAVAILABLE','Unavailable')}));
    }
  });
  await logger.close();
  const records=lines.map(line=>JSON.parse(line));
  assert.deepEqual(records.filter(r=>r.event==='UPSTREAM_CAUSE').map(r=>r.originalCode),['CERT_HAS_EXPIRED','ETIMEDOUT']);
  assert.ok(records.findIndex(r=>r.event==='UPSTREAM_CAUSE')<records.findIndex(r=>r.event==='HTTP_UPSTREAM_ERROR'));
  assert.ok(records.some(r=>r.mappedCode==='UPSTREAM_UNAVAILABLE' && r.method==='GET'));
  assert.doesNotMatch(lines.join(''),/PRIVATE_/);
  assert.equal(logger.metrics.snapshot().upstream.failed,3);
});

test('Splunk-first distinguishes blocked disclosure and rejected responses without duplicate analysis',async()=>{
  const url='https://vertex.example/connectors/demo';
  const config=readConfig({...apicAuthConfig,SERVER_API_KEY:'synthetic-server-key-123456',
    APIC_PLATFORM_URL:'https://analytics.example',APIC_ANALYTICS_SERVICE:'analytics',APIC_ORG:'dev',APIC_CATALOG:'internal',
    APIC_SPEC_URL_TEMPLATE:'https://management.example/spec/{apiId}',SPLUNK_HOSTNAME:'https://splunk.example',
    SPLUNK_TOKEN:'synthetic-splunk-token',SPLUNK_INDEX_APIC:'api',SPLUNK_INDEX_ACE:'ace',LOG_HTTP_BODY:'none',
    LOG_FORMAT:'json',LLM_MODE:'test',LLM_URL:url,LLM_ALLOWED_URL:url,LLM_API_KEY:'Custom synthetic-vertex-key'});
  const lines:string[]=[];
  const logger=createLogger({config:{LOG_DESTINATION:'stdout'},stdout:s=>{lines.push(s);}});
  let calls=0;
  for (const password of ['diagnostic','PRIVATE_PASSWORD']) {
    const id='PRIVATE_TRANSACTION';
    const analyzer=new Analyzer(config,async target=>{
      if (String(target)===url) {calls++;return Response.json({success:true,response:'{"summary":"PRIVATE_REPLY"}'});}
      assert.equal(new URL(String(target)).hostname,'splunk.example');
      return Response.json({results:[{index:'api',api_ref:'demo:v1',global_transaction_id:id,
        status_code:500,_raw:JSON.stringify({password})}]});
    });
    const result=await runWithLogContext(logger,()=>analyzer.analyzeTransaction({transaction_id:id}));
    assert.match(result.analysis,/HTTP 500/);
  }
  await logger.close();
  const records=lines.map(line=>JSON.parse(line));
  assert.equal(calls,1);
  assert.equal(records.filter(r=>r.event==='TASK_FINISHED' && r.stage==='DETERMINISTIC_ANALYSIS').length,2);
  assert.ok(records.some(r=>r.stage==='ANALYTICS_ENRICHMENT' && r.outcome==='skipped'));
  assert.ok(records.some(r=>r.event==='LLM_GATE_DECISION' && r.outcome==='blocked'));
  assert.ok(records.some(r=>r.stage==='LLM_RESPONSE_VALIDATION' && r.reasonCode==='LLM_RESPONSE_REJECTED'));
  assert.equal(logger.metrics.snapshot().llm.failed,1);
  assert.equal(logger.metrics.snapshot().llmSecurityBlocks,2);
  assert.doesNotMatch(lines.join(''),/PRIVATE_|synthetic-vertex-key|synthetic-splunk-token/);
});

test('headers precede full body completion without function tracing',async()=>{
  const lines:string[]=[];
  const logger=createLogger({config:{LOG_DESTINATION:'stdout',LOG_FUNCTION_TRACE:false},stdout:s=>{lines.push(s);}});
  let deliver!:()=>void;
  const body=new ReadableStream<Uint8Array>({start(c){
    deliver=()=>{c.enqueue(new TextEncoder().encode('ok'));c.close();};
  }});
  const result=runWithLogContext(logger,()=>requestText(async()=>new Response(body),'synthetic',
    'https://example.invalid/item?token=PRIVATE',{method:'POST'},5000));
  await new Promise<void>(resolve=>setImmediate(resolve));
  await logger.flush();
  assert.match(lines.join(''),/HTTP_RESPONSE_IN/);
  assert.doesNotMatch(lines.join(''),/HTTP_UPSTREAM_COMPLETED/);
  await new Promise(resolve=>setTimeout(resolve,35));
  deliver();
  assert.equal(await result,'ok');
  await logger.close();
  const events=lines.map(s=>JSON.parse(s));
  const headers=events.find(e=>e.event==='HTTP_RESPONSE_IN');
  const completed=events.filter(e=>e.event==='HTTP_UPSTREAM_COMPLETED');
  assert.equal(completed.length,1);
  const end=completed[0];
  assert.ok(end.durationMs>=headers.durationMs+20);
  assert.deepEqual([end.requestId,end.method,end.upstreamService,end.status,end.outcome],
    [headers.requestId,'POST','synthetic',200,'completed']);
  assert.match(end.url,/example.invalid\/item/);
  assert.doesNotMatch(lines.join(''),/PRIVATE/);
  assert.equal(logger.metrics.snapshot().upstream.requests,1);
});

const connector='https://vertex.example/connectors/demo';
const settings=readConfig({...apicAuthConfig,SERVER_API_KEY:'synthetic-server-key-123456',
  APIC_PLATFORM_URL:'https://analytics.example',APIC_ANALYTICS_SERVICE:'analytics',APIC_ORG:'dev',APIC_CATALOG:'internal',
  APIC_SPEC_URL_TEMPLATE:'https://management.example/spec/{apiId}',SPLUNK_HOSTNAME:'https://splunk.example',
  SPLUNK_TOKEN:'synthetic-splunk-token',SPLUNK_INDEX_APIC:'api',SPLUNK_INDEX_ACE:'ace',LOG_HTTP_BODY:'none',
  LLM_MODE:'test',LLM_URL:connector,LLM_ALLOWED_URL:connector,LLM_API_KEY:'Custom synthetic-vertex-key'});
const transaction_id='synthetic-global-777';
const row={index:'api',global_transaction_id:transaction_id,transaction_id:'synthetic-local-33',api_ref:'demo:v1',
  status_code:500,_raw:JSON.stringify({password:'PRIVATE_SECRET',errorCode:'DEMO_TEST'})};

test('final identity decision accounts for credentials obtained during Swagger retrieval',async()=>{
  const lines:string[]=[];
  const logger=createLogger({config:{LOG_DESTINATION:'stdout'},stdout:s=>{lines.push(s);}});
  const analyzer=new Analyzer({...settings,LLM_MODE:'disabled'},mockApicAuthentication(async target=>{
    if (new URL(String(target)).hostname==='splunk.example') return Response.json({results:[{...row,status_code:400}]});
    return Response.json({openapi:'3.0.1',info:{'x-ibm-name':'demo',version:'v1'},paths:{}});
  },'demo'));
  const result=await runWithLogContext(logger,()=>analyzer.analyzeTransaction({transaction_id}));
  await logger.close();
  assert.equal(result.apiId,'UNKNOWN');
  assert.ok(result.warnings.includes('IDENTITY_WITHHELD'));
  const ends=lines.map(s=>JSON.parse(s)).filter(e=>e.event==='TASK_FINISHED');
  assert.deepEqual(ends.filter(e=>e.stage==='API_IDENTITY').map(e=>[e.outcome,e.reasonCode]),
    [['blocked','IDENTITY_REST_WITHHELD']]);
  for (const stage of ['LLM_ENRICHMENT','SWAGGER_EXTRACTION','SANITIZATION','OUTBOUND_WIRE','LLM_RESPONSE_VALIDATION'])
    assert.ok(ends.some(e=>e.stage===stage && e.outcome==='skipped' && e.reasonCode==='LLM_DISABLED'),stage);
  assert.equal(logger.metrics.snapshot().llmSecurityBlocks,0);
});

test('release, evidence, sanitization, wire and response blocks count once per attempt',async()=>{
  const cases=[
    {stage:'LLM_RELEASE',config:{LOG_HTTP_BODY:'all' as const}},
    {stage:'LLM_EVIDENCE',config:{APIC_TRANSACTION_FIELD:'transaction_id' as const}},
    {stage:'SANITIZATION',config:{LLM_API_KEY:'transaction:1'}},
    {stage:'OUTBOUND_WIRE',config:{LLM_API_KEY:'Treat both UTF-8'}},
    {stage:'LLM_RESPONSE_VALIDATION',config:{}},
    {stage:'success',config:{}},
  ];
  for (const {stage,config} of cases) {
    const lines:string[]=[];
    const logger=createLogger({config:{LOG_DESTINATION:'stdout'},stdout:s=>{lines.push(s);}});
    const local=stage==='LLM_EVIDENCE';
    const analyzer=new Analyzer({...settings,...config},async target=>{
      if (String(target)!==connector)
        return Response.json({results:[local?{...row,global_transaction_id:undefined}:row]});
      return Response.json({success:true,response:JSON.stringify({
        summary:stage==='success'?'Gateway fault':'PRIVATE_SECRET',probableCause:'Possible upstream fault.',confidence:'low',
        evidence:[{ref:'splunk:1',explanation:'Server error.'}],nextSteps:[],missingInformation:[]})});
    });
    const result=await runWithLogContext(logger,()=>analyzer.analyzeTransaction({transaction_id:local?row.transaction_id:transaction_id}));
    await logger.close();
    const records=lines.map(s=>JSON.parse(s));
    const stats=logger.metrics.snapshot();
    assert.equal(stats.llmSecurityBlocks,stage==='success'?0:1,stage);
    assert.equal(stats.llm.requests,stage==='success'||stage==='LLM_RESPONSE_VALIDATION'?1:0,stage);
    assert.equal(stats.llm.failed,stage==='LLM_RESPONSE_VALIDATION'?1:0,stage);
    if (stage==='success') assert.match(result.analysis,/Gateway fault/);
    else assert.ok(records.some(e=>e.event==='TASK_FINISHED' && e.stage===stage && e.outcome==='blocked'),stage);
    assert.match(result.analysis,/HTTP 500/);
    const active=new Set<string>();
    for (const e of records) {
      const key=[e.requestId,e.spanId,e.parentSpanId,e.stage].join('/');
      if (e.event==='TASK_STARTED') {assert.ok(!active.has(key),key);active.add(key);}
      if (e.event==='TASK_FINISHED' && e.outcome!=='skipped') {
        assert.ok(active.delete(key),key);
        assert.ok(e.durationMs>=0);
      }
    }
    assert.equal(active.size,0,stage);
    assert.ok(records.findIndex(e=>e.event==='TASK_STARTED' && e.stage==='REPORT_GENERATION')>
      records.findIndex(e=>e.event==='TASK_FINISHED' && e.stage==='LLM_ENRICHMENT'));
    assert.doesNotMatch(lines.join(''),/PRIVATE_SECRET/);
  }
});

test('filtered transport failures and malformed envelopes are not disclosure blocks',async()=>{
  const logger=createLogger({config:{LOG_LEVEL:'fatal',LOG_DESTINATION:'stdout'},stdout:()=>{}});
  for (const reply of [()=>Response.json({},{status:502}),()=>Response.json({success:true,response:'bad json'}),
    ()=>{throw new DOMException('timeout','TimeoutError');},()=>{throw Object.assign(new Error(),{code:'CERT_HAS_EXPIRED'});}]){
    const analyzer=new Analyzer(settings,async target=>String(target)===connector?reply():Response.json({results:[row]}));
    const result=await runWithLogContext(logger,()=>analyzer.analyzeTransaction({transaction_id}));
    assert.ok(result.warnings.includes('LLM_FAILED'));
  }
  await logger.close();
  const stats=logger.metrics.snapshot();
  assert.equal(stats.llm.failed,4);
  assert.equal(stats.llmSecurityBlocks,0);
});

test('unverified and inconsistent ownership count independently even with logging filtered',async()=>{
  const logger=createLogger({config:{LOG_LEVEL:'fatal',LOG_DESTINATION:'stdout'},stdout:()=>{}});
  const flow=createPrivateAnalysis({server:settings,policy:loadPolicy(),
    mapping:{SPLUNK_INDEX_APIC:'api',SPLUNK_INDEX_ACE:'ace'}},async()=>{throw Error('unexpected transport');});
  await runWithLogContext(logger,async()=>{
    for (const owner of [undefined,'different-owner']) {
      const input=JSON.stringify({results:[{...row,global_transaction_id:owner}]});
      await assert.rejects(flow.analyze(input,transaction_id),{code:'INTERNAL_ANALYSIS_BLOCKED'});
    }
  });
  await logger.close();
  assert.equal(logger.metrics.snapshot().llmSecurityBlocks,2);
  assert.equal(logger.metrics.snapshot().llm.requests,0);
});
