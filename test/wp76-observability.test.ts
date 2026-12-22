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
import {apicAuthConfig} from './apic-fixtures.js';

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
