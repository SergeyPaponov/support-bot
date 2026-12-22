import {test} from 'node:test';
import assert from 'node:assert/strict';
import {once} from 'node:events';
import {createMetrics} from '../src/observability/metrics.js';
import {createLogger} from '../src/logger.js';
import {createApp} from '../src/app.js';
import {config, headers} from './operational-fixtures.js';

test('metrics have fixed dimensions, independent snapshots and idempotent completion',()=>{
  const metrics=createMetrics();
  const first=metrics.snapshot();
  const end=metrics.analysis();
  assert.equal(metrics.snapshot().analysis.active,1);
  for (let i=0;i<10000;i++) metrics.upstream()(i%2?'failed':'completed');
  end('partial');
  end('failed');
  metrics.blockLlm();
  const current=metrics.snapshot();
  assert.equal(current.analysis.active,0);
  assert.equal(current.analysis.partial,1);
  assert.equal(current.analysis.failed,0);
  assert.equal(current.llmSecurityBlocks,1);
  assert.equal(current.upstream.failed,5000);
  assert.equal(current.upstream.durationMs.count,10000);
  assert.equal(current.upstream.durationMs.buckets.reduce((a,b)=>a+b),10000);
  assert.equal(current.upstream.durationMs.buckets.length,first.upstream.durationMs.buckets.length);
  assert.ok(current.uptimeSeconds>=first.uptimeSeconds);
  current.upstream.durationMs.buckets.length=0;
  assert.deepEqual(metrics.snapshot().upstream.durationMs.upperBounds,first.upstream.durationMs.upperBounds);
  assert.ok(metrics.snapshot().upstream.durationMs.buckets.length>0);
  assert.equal(first.upstream.requests,0);
});

test('concurrent HTTP analyses count partial, successful and failed operations with logging filtered',async()=>{
  const logger=createLogger({config:{LOG_LEVEL:'fatal',LOG_DESTINATION:'stdout'},stdout:()=>{}});
  let release!:()=>void, signal!:()=>void;
  const barrier=new Promise<void>(resolve=>{release=resolve;});
  const entered=new Promise<void>(resolve=>{signal=resolve;});
  let count=0;
  const server=createApp(config,{async analyzeTransaction({transaction_id:id}){
    if (++count===3) signal();
    await barrier;
    if (id==='synthetic-fail') throw new Error('failed');
    return {transactionId:id,apiId:'UNKNOWN',analysis:'ok',sources:{splunk:1,apiConnect:0,specification:'Not required'},
      warnings:id==='synthetic-partial'?['CHAIN_INCOMPLETE']:[]};
  }},{logger}).listen(0,'127.0.0.1');
  await once(server,'listening');
  try {
    const addr=server.address();assert.ok(addr && typeof addr!=='string');
    const pending=['ok','partial','fail'].map(async suffix=>{
      const r=await fetch('http://127.0.0.1:'+addr.port+'/api/analyze',{method:'POST',headers,
        body:JSON.stringify({transaction_id:'synthetic-'+suffix})});
      await r.text();
      return r.status;
    });
    await entered;
    assert.equal(logger.metrics.snapshot().analysis.active,3);
    release();
    assert.deepEqual(await Promise.all(pending),[200,200,500]);
    const snapshot=logger.metrics.snapshot();
    assert.equal(snapshot.http.requests,3);
    assert.equal(snapshot.http.failed,1);
    assert.equal(snapshot.analysis.active,0);
    assert.equal(snapshot.analysis.completed,1);
    assert.equal(snapshot.analysis.failed,1);
    assert.equal(snapshot.analysis.partial,1);
    assert.doesNotMatch(JSON.stringify(snapshot),/synthetic|http:|authorization/);
  } finally {release();server.close();await logger.close();}
});
