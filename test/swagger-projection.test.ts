import {runWithLogContext} from '../src/observability/context.js';
import {createLogger} from '../src/logger.js';
import type {Documents} from '../src/llm/context-builder.js';
import './synthetic-connector.js';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {extractSwaggerContext} from '../src/llm/swagger-context.js';
import {createPrivateAnalysis} from '../src/llm/private-analysis.js';
import {loadPolicy} from '../src/sanitization/policy.js';
import {checkWire,serializeRequest} from '../src/llm/outbound-security-gate.js';

const selector={path:'/orders/42',method:'POST',statusCode:400};
const info={'x-ibm-name':'demo',version:'v1'};
const schema={type:'object',required:['items'],properties:{
  items:{type:'array',minItems:2,items:{type:'integer',minimum:1},description:'PRIVATE'},
  nested:{type:'object',properties:{amount:{type:'number',minimum:3,enum:['PRIVATE']}}},
  code:{type:'string',format:'uuid',pattern:'PRIVATE',anyOf:[{maxLength:4},{minLength:8}]},
  hidden:{type:'string',default:'PRIVATE'}}};
const body={in:'body',name:'payload',schema};
const legacy={swagger:'2.0',info,consumes:['application/json'],produces:['application/xml'],
  paths:{'/orders/{id}':{post:{parameters:[body],produces:[]}}}};
const operation={requestBody:{content:{'application/json':{schema},'application/xml':{schema}}},
  responses:{400:{content:{'application/problem+json':{schema:{type:'string',example:'PRIVATE'}}}},
    default:{content:{'text/plain':{}}},200:{content:{'text/xml':{}}}}};
const tooDeep={openapi:'3.1.0',info,paths:{'/submit':{post:operation}},'x-ibm-configuration':{assembly:'PRIVATE'}};

const content={'application/json':{schema:{$ref:'#/components/schemas/Order'}},'application/xml':{}};
const spec={...tooDeep,components:{schemas:{Order:schema}},
  paths:{'/submit':{post:{...operation,requestBody:{content}}}}};

test('Swagger overrides remove shadowed dependencies while preserving original keys and recursive pointers',()=>{
  const p={name:'id',in:'query',type:'integer'};
  const ref={$ref:'#/definitions/A~1B~0C'};
  const input={...legacy,parameters:{Old:{...p,type:'string'}},definitions:{'A/B~C':{properties:{'x-field':ref}}},
    paths:{'/orders/{id}':{parameters:[{$ref:'#/parameters/Old'},body],post:{parameters:[p],produces:[],
      responses:{400:{$ref:'#/responses/Failure'}}}}},responses:{Failure:{schema:ref}}};
  const before=structuredClone(input);
  const result=extractSwaggerContext(input,selector);
  assert.deepEqual(input,before);
  assert.deepEqual(JSON.parse(JSON.stringify(result)),{swagger:"2.0",consumes:input.consumes,definitions:input.definitions,responses:input.responses,
    paths:{'/orders/{id}':{parameters:[body],post:input.paths['/orders/{id}'].post}}});
});

test('unsafe, missing, malformed, excessive and ambiguous selections are omitted',()=>{
  for (const $ref of ['#/components/schemas/a~3','https://example.invalid/x','#/components/schemas/absent',
    '#/components/schemas/__proto__','#/components/securitySchemes/key']) {
    assert.equal(extractSwaggerContext({...spec,paths:{'/orders/42':{post:{requestBody:{$ref}}}}},selector),undefined);
  }
  assert.equal(extractSwaggerContext({...legacy,info:{description:'a'.repeat(128001)}},selector),undefined);
  assert.equal(extractSwaggerContext(legacy,{...selector,uri:'/unrelated'}),undefined);
});

const grants=['/spec/**/content/application~1json','/spec/**/content/application~1problem+json','/spec/consumes/0',
  '/spec/**/minItems','/spec/**/items','/spec/**/format','/spec/**/anyOf','/spec/**/nested/properties'];
async function wire(document:unknown,paths=grants,path='/submit',structure=true,status=400,exactSpecRules=false) {
  const policy=loadPolicy();
  if (exactSpecRules) policy.rules=policy.rules.filter(rule=>!rule.path.startsWith('/spec/'));
  for (const path of paths) policy.rules.push({path,action:'allow'});
  const id='synthetic-transaction-123';
  const row={index:'api',global_transaction_id:id,status_code:status,api_name:'demo',api_version:'v1',request_method:'POST',
    _raw:JSON.stringify({operation_path:path,request_content_type:'application/json',request_body:'{}',errorCode:'DEMO_TEST'})};
  const rule={source:'APIC',eventType:'APIC_TRANSACTION',path:'/raw/errorCode',format:'json',code:'DEMO_TEST',
    category:'REQUEST_VALIDATION',contractRelevant:true};
  let docs:Documents|undefined;
  const flow=createPrivateAnalysis({policy,mapping:{SPLUNK_INDEX_APIC:'api',SPLUNK_INDEX_ACE:'ace'},
    diagnosticsJson:JSON.stringify({rules:[rule]}),disclosure:{structure,constraintFields:['items','nested','amount','code']},
    server:{LOG_ADDITIONAL_SENSITIVE_FIELDS:'',LLM_URL:'https://example.invalid/complete',LLM_API_KEY:'PRIVATE-LLM-KEY',
      UPSTREAM_TIMEOUT_MS:1000,LLM_MAX_RESPONSE_BYTES:2097152,SPLUNK_TOKEN:'PRIVATE-SPLUNK-TOKEN'}},async(_,init)=>{
    const files=JSON.parse(String(init?.body)).files;
    assert.equal(files.length,2);
    docs=files.map((file:{data:string})=>JSON.parse(Buffer.from(file.data,'base64').toString()));
    return Response.json({success:true,response:JSON.stringify({recommendations:['REVIEW_EVIDENCE']})});
  });
  const handle=await flow.analyze(JSON.stringify({results:[row]}),id,JSON.stringify(document));
  const summary=flow.inspect(handle);
  await flow.send(flow.prepare(handle));
  assert.ok(docs);
  assert.doesNotMatch(JSON.stringify(docs[1]),/PRIVATE|hidden|assembly|x-ibm|\/submit|demo|pattern|enum/);
  return {docs,contract:docs[1],summary};
}

test('OpenAPI 3.0 and 3.1 wire includes only permitted media and complete authorized constraints',async()=>{
  for (const openapi of ['3.0.3','3.1.0']) {
    const {contract,docs}=await wire({...spec,openapi});
    assert.ok(contract.available);
    assert.deepEqual(contract.requestMediaTypes,['application/json']);
    assert.deepEqual(contract.responseMediaTypes,['application/problem+json']);
    assert.deepEqual(contract.constraints,[
      {field:'items',type:'array',required:true,minItems:2,items:{type:'integer',minimum:1}},
      {field:'nested',type:'object'},{field:'amount',parents:['nested'],type:'number',minimum:3},
      {field:'code',type:'string',format:'uuid',anyOf:[{maxLength:4},{minLength:8}]}]);
    const forged=structuredClone(docs);
    Object.assign(forged[1],{requestMediaTypes:['application/xml']});
    assert.throws(()=>checkWire(serializeRequest(forged),docs,()=>{}));
    assert.throws(()=>checkWire(serializeRequest(docs),docs,value=>{
      if (value==='application/json') throw new Error('protected');
    }));
  }
});

test('Swagger template uses inherited request media and explicit empty response override',async()=>{
  const {contract,summary}=await wire(legacy,grants,selector.path,true,422);
  assert.ok(contract.available);
  assert.deepEqual(contract.requestMediaTypes,['application/json']);
  assert.equal(contract.responseMediaTypes,undefined);
  assert.equal(summary.validation.status,'INSUFFICIENT_INFORMATION');
});

test('no implicit media, partial alternatives or unverified API disclosure',async()=>{
  const {contract}=await wire(spec,[]);
  assert.ok(contract.available);
  assert.doesNotMatch(JSON.stringify(contract),/MediaTypes|anyOf|minItems|uuid|amount/);
  const partial={...spec,components:{schemas:{Order:{...schema,properties:{...schema.properties,
    code:{anyOf:[{maxLength:4},{pattern:'PRIVATE'}]}}}}}};
  const restricted=await wire(partial);
  assert.ok(restricted.contract.available);
  assert.doesNotMatch(JSON.stringify(restricted.contract),/anyOf/);
  for (const result of [await wire(spec,grants,'/submit',false),await wire({...spec,info:{...info,version:'v2'}}),
    await wire(tooDeep),await wire(undefined),await wire(spec,grants,'/submit',true,500)])
    assert.deepEqual(result.contract,{available:false});
});

test('extraction diagnostics distinguish unavailable, reference and policy decisions without raw data',async()=>{
  const lines:string[]=[];
  const write=(line:string)=>{lines.push(line);};
  const logger=createLogger({config:{LOG_DESTINATION:'stdout',LOG_LEVEL:'debug'},stdout:write,stderr:write});
  await runWithLogContext(logger,async()=>{
    await wire(spec,grants,'/submit',false);
    await wire(undefined);
    await wire({...spec,components:{schemas:{}}});
  });
  const records=lines.map(line=>JSON.parse(line)).filter(r=>String(r.stage).startsWith('SWAGGER_'));
  for (const stage of ['EXTRACTION_STARTED','OPERATION_RESOLVED','EXTRACTION_COMPLETED','CONTEXT_UNAVAILABLE',
    'REFERENCE_UNRESOLVED','CONTEXT_WITHHELD']) {
    const r=records.find(entry=>entry.stage==='SWAGGER_'+stage);
    assert.ok(r && r.durationMs>=0 && r.documentBytes>=0 && r.contextBytes>=0,stage);
  }
  assert.doesNotMatch(JSON.stringify(records),/PRIVATE|assembly|\/submit|synthetic-transaction/);
});

test('MEDIUM-01 inherited body uses original permission pointers after a preceding override',async()=>{
  const query={in:'query',name:'page',type:'integer'};
  const document={...legacy,paths:{'/submit':{parameters:[query,body],
    post:{parameters:[{...query,minimum:1}]}}}};
  const original='/spec/paths/~1submit/parameters/1/schema';
  const compact='/spec/paths/~1submit/parameters/0/schema';
  const send=(root:string,field:string)=>wire(document,
    ['/spec/swagger',root+'/type',field+'/properties/items/minItems'],'/submit',true,400,true);
  const denied=await send(compact,compact);
  assert.deepEqual(denied.contract,{available:false});
  const approved=await send(original,original);
  assert.deepEqual(approved.contract,{available:true,version:'SWAGGER_2',type:'object',
    scope:'SELECTED_CONSTRAINTS',constraints:[{field:'items',minItems:2}]});
  const wrongField=await send(original,compact);
  assert.deepEqual(wrongField.contract,{available:true,version:'SWAGGER_2',type:'object',scope:'REQUEST_ROOT_ONLY'});
  assert.deepEqual(approved.summary,denied.summary);
  assert.deepEqual(approved.summary,wrongField.summary);
});
