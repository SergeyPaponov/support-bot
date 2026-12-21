import './synthetic-connector.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { extractSwaggerContext as extract } from '../src/llm/swagger-context.js';
import { createPrivateAnalysis } from '../src/llm/private-analysis.js';
import { loadPolicy } from '../src/sanitization/policy.js';

const selector={method:'POST',path:'/orders/7',statusCode:422};
const route='/orders/{id}';
const parameters=[{in:'path',name:'id',required:true,type:'string'}];
const ref=(name:string)=>({$ref:'#/definitions/'+name});
const rules={type:'object',description:'contract',required:['security'],additionalProperties:false,
  properties:{security:{type:'string',pattern:'abc',enum:['abc'],minLength:2,maxLength:5},
    servers:{type:'number',multipleOf:2,exclusiveMinimum:1},'x-field':{type:'boolean',default:false},
    info:{type:'array',uniqueItems:true,items:{oneOf:[ref('Child'),{type:'number'}]}}}};
const post={description:'new',parameters:[{in:'body',name:'payload',schema:ref('Root')}],
  responses:{422:{schema:ref('Child')},default:{description:'failure'}}};
const swagger={swagger:'2.0',basePath:'/api',consumes:['application/json'],produces:['application/json'],
  'x-ibm-configuration':{assembly:'private'},paths:{[route]:{parameters,get:{},post:{...post,
    tags:['private'],security:[],produces:[],responses:{...post.responses,200:{schema:ref('Unused')}}}},
    '/other':{post}},definitions:{Root:{...rules,'x-private':true},Child:{allOf:[ref('Root')]},Unused:{}}};

test('Swagger 2 keeps only the selected operation and recursive schema closure without mutating input',()=>{
  const original=structuredClone(swagger);
  const result=extract(swagger,{...selector,path:'/api/orders/7?q=1'});
  assert.deepEqual(JSON.parse(JSON.stringify(result)),{swagger:'2.0',consumes:['application/json'],paths:{[route]:{parameters,post:{...post,produces:[]}}},
    definitions:{Root:rules,Child:{allOf:[ref('Root')]}}});
  assert.deepEqual(swagger,original);
  assert.notEqual(result?.paths,swagger.paths);
});
test('only 400/422, exact route preferred, ambiguous paths and invalid dependencies omitted',()=>{
  for (const statusCode of [200,400,401,403,404,422,429,500,599])
    assert.equal(!!extract(swagger,{...selector,statusCode}),[400,422].includes(statusCode));
  assert.equal(extract(swagger,{...selector,method:'PATCH'}),undefined);
  const paths={...swagger.paths,'/orders/{other}':{post}};
  assert.equal(extract({...swagger,paths},selector),undefined);
  assert.deepEqual(extract({...swagger,paths:{...paths,'/orders/7':{post:{description:'exact'}}}},selector)?.paths,
    {'/orders/7':{post:{description:'exact'}}});
  for (const $ref of ['#/definitions/Missing','https://example.invalid/a','#/components/securitySchemes/key'])
    assert.equal(extract({...swagger,definitions:{Root:{$ref}}},selector),undefined);
});
test('OpenAPI 3 requestBody and response reuse a shared schema without exposing other components',()=>{
  const schema={$ref:'#/components/schemas/Card'};
  const content={'application/json':{schema}};
  const op={requestBody:{$ref:'#/components/requestBodies/Body'},responses:{'4XX':{content}}};
  const components={requestBodies:{Body:{content}},schemas:{Card:{nullable:true,not:{type:'number'}}}};
  const expected={openapi:'3.1.0',paths:{[route]:{post:op}},components};
  const result=extract({...expected,components:{...components,securitySchemes:{key:{}},schemas:{...components.schemas,Unused:{}}}},selector);
  assert.deepEqual(JSON.parse(JSON.stringify(result)),expected);
});

const original={openapi:'3.0.1',info:{'x-ibm-name':'demo',version:'v1'},'x-ibm-configuration':{assembly:'PRIVATE'},
  paths:{'/submit':{post:{description:'PRIVATE',requestBody:{content:{'application/json':{schema:{
    type:'object',properties:{accountId:{type:'string',maxLength:3,default:'PRIVATE'}}}}}}}}}};
async function send(status_code:number,spec:unknown,structure=true) {
  const id='PRIVATE-TRANSACTION';
  const row={index:'api',global_transaction_id:id,status_code,api_name:'demo',api_version:'v1',request_method:'POST',
    _raw:JSON.stringify({operation_path:'/submit',request_content_type:'application/json',
      request_body:JSON.stringify({accountId:'PRIVATE_ACCOUNT'}),errorCode:'DEMO_TEST'})};
  const rule={source:'APIC',eventType:'APIC_TRANSACTION',path:'/raw/errorCode',format:'json',code:'DEMO_TEST',
    category:'REQUEST_VALIDATION',contractRelevant:true};
  let files:string[]=[];
  const api=createPrivateAnalysis({policy:loadPolicy(),mapping:{SPLUNK_INDEX_APIC:'api',SPLUNK_INDEX_ACE:'ace'},
    diagnosticsJson:JSON.stringify({rules:[rule]}),disclosure:{structure,validation:true},
    server:{LOG_ADDITIONAL_SENSITIVE_FIELDS:'',LLM_URL:'https://example.invalid/complete',LLM_API_KEY:'PRIVATE-LLM-KEY',
      UPSTREAM_TIMEOUT_MS:1000,LLM_MAX_RESPONSE_BYTES:2097152,SPLUNK_TOKEN:'PRIVATE-SPLUNK-TOKEN'}},async(_,init)=>{
    files=JSON.parse(String(init?.body)).files.map((f:{data:string})=>Buffer.from(f.data,'base64').toString());
    return Response.json({success:true,response:JSON.stringify({recommendations:['REVIEW_EVIDENCE']})});
  });
  const handle=await api.analyze(JSON.stringify({results:[row]}),id,JSON.stringify(spec));
  const summary=api.inspect(handle);
  await api.send(api.prepare(handle));
  assert.equal(files.length,2);
  assert.doesNotMatch(files.join(''),/PRIVATE|accountId|x-ibm|\/submit/);
  return {summary,contract:JSON.parse(files[1]!)};
}
test('decoded wire remains restricted and extraction failure leaves local validation intact',async()=>{
  const valid=await send(400,original);
  assert.equal(valid.summary.validation.status,'FAILED');
  assert.deepEqual(valid.contract,{available:true,version:'OPENAPI_3',type:'object',scope:'REQUEST_ROOT_ONLY'});
  const broken={paths:{'/submit':{post:{...original.paths['/submit'].post,responses:{400:{$ref:'#/components/responses/missing'}}}}}};
  const omitted=await send(400,{...original,...broken});
  assert.deepEqual(omitted.summary,valid.summary);
  assert.deepEqual(omitted.contract,{available:false});
  for (const result of [await send(400,undefined),await send(400,original,false),await send(500,original)])
    assert.deepEqual(result.contract,{available:false});
  assert.equal((await send(422,original)).contract.available,true);
});
