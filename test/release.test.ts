import { test } from 'node:test';
import assert from 'node:assert/strict';
import { config, input, httpInput, mockAnalyzer } from './operational-fixtures.js';
import { requestCompletion } from '../src/llm.js';
import { createPrivateAnalysis } from '../src/llm/private-analysis.js';
import { loadPolicy } from '../src/sanitization/policy.js';

const pending = {code:'LLM_RELEASE_PENDING',status:503};
test('Release pending blocks both legacy Analyzer paths after Analytics and Management',async()=>{
  const f = mockAnalyzer();
  await assert.rejects(f.analyzer.analyze(input),pending);
  assert.equal(f.calls(),2);
  await assert.rejects(f.analyzer.analyzeTransaction(httpInput),pending);
  assert.equal(f.calls(),4);
});
test('Even an injected transport cannot send legacy or approved single-use WP6 requests',async()=>{
  let calls = 0;
  const transport = async()=>{ calls++; return Response.json({success:true,response:'unexpected'}); };
  await assert.rejects(requestCompletion(config,transport,'test',{logs:[],spec:{},validationFindings:[],
    sanitization:{policyVersion:1,shapeIsNotValidationEquivalent:true,validationScope:'individual constraints only'}}),pending);
  const api = createPrivateAnalysis({server:{...config,LLM_URL:'https://example.invalid/complete'},
    mapping:{SPLUNK_INDEX_ACE:'ace',SPLUNK_INDEX_APIC:'api'},policy:loadPolicy()},transport);
  const handle = await api.analyze(JSON.stringify({results:[{index:'api',global_transaction_id:'tx-example',
    status_code:500,_raw:'{}'}]}),'tx-example');
  const ticket = api.prepare(handle);
  await assert.rejects(api.send(ticket),pending);
  await assert.rejects(api.send(ticket),{code:'OUTBOUND_BLOCKED'});
  assert.equal(calls,0);
});
