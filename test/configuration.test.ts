import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readConfig, validateRuntime } from '../src/config.js';
import { transactionAnalysisInput, transactionSearchWindow } from '../src/contracts.js';
import { Providers } from '../src/providers.js';
import { Analyzer } from '../src/analyzer.js';
import { apicAuthConfig } from './apic-fixtures.js';

const env={...apicAuthConfig,APP_ENV:'test',SERVER_API_KEY:'private-server-credential-0001',
  LOG_DESTINATION:'stdout',LOG_HTTP_BODY:'none',APIC_PLATFORM_URL:'https://analytics.example',
  APIC_ANALYTICS_SERVICE:'svc',APIC_ORG:'org',APIC_CATALOG:'cat',APIC_SPEC_URL_TEMPLATE:'https://mgmt.example/spec/{apiId}',
  SPLUNK_HOSTNAME:'https://splunk.example',SPLUNK_TOKEN:'private-splunk',SPLUNK_INDEX_APIC:'api',SPLUNK_INDEX_ACE:'ace'};
const active={...env,LLM_MODE:'test',LLM_API_KEY:'Custom private-vertex',LLM_URL:'https://one.example/path/connector',
  LLM_ALLOWED_URL:'https://one.example/path/connector'};
const id='synthetic-configuration-transaction';

test('disabled connector needs no credentials, settings are immutable and invalid values are named safely',()=>{
  const c=readConfig(env);
  assert.equal(c.LLM_MODE,'disabled');
  assert.equal(c.APIC_PAGE_SIZE,100);
  assert.equal(c.UPSTREAM_TIMEOUT_MS,20000);
  assert.ok(Object.isFrozen(c));
  assert.ok(validateRuntime(c));
  for (const [name,value] of Object.entries({
    APP_ENV:'unknown',LLM_MODE:'yes',PORT:'-1',APIC_PAGE_SIZE:'101',LOG_INCLUDE_STACK:'1',
    LOG_LEVEL:'verbose',UPSTREAM_TIMEOUT_MS:'NaN',APIC_PLATFORM_URL:'invalid',SPLUNK_TOKEN:undefined,
    LLM_API_KEY:'',LLM_ALLOWED_URL:undefined,APIC_TOKEN_PASSWORD:'',APIC_TOKEN_URL:'https://user:private@host/token',
    APIC_SPEC_URL_TEMPLATE:'https://example/spec/{apiId}?token=private',
  })) assert.throws(()=>validateRuntime(readConfig({...active,[name]:value})),error=>{
    assert.match(String(error),new RegExp(name));
    assert.doesNotMatch(String(error),/private|unknown|verbose|synthetic/);
    return true;
  });
  assert.throws(()=>transactionAnalysisInput.parse({transaction_id:id,LLM_URL:active.LLM_URL}));
});

test('even matching destination pins cannot enable insecure or credential-bearing endpoints',()=>{
  for (const url of ['http://localhost/path','https://user:pass@one.example/path','https://one.example/path?secret=x',
    'https://one.example/private-vertex','https://one.example/%70rivate-vertex','https://one.example/a/../b',
    'https://one.example/path#fragment','invalid'])
    assert.throws(()=>readConfig({...active,LLM_URL:url,LLM_ALLOWED_URL:url}),/LLM_/);
});

test('two deployments route all services with the same application modules and no network',async()=>{
  for (const label of ['one','two']) {
    const destination='https://'+label+'.example/'+(label==='one'?'gateway/v2/id':'alternate/org/cat/connector');
    const c=readConfig({...active,LLM_URL:label==='one'?destination:'https://two.example/alternate/{org}/{catalog}/{connector_id}',
      LLM_ALLOWED_URL:destination,LLM_ORG:'org',LLM_CATALOG:'cat',LLM_CONNECTOR_ID:'connector',
      APIC_PAGE_SIZE:'25',APIC_TOKEN_URL:'https://auth.'+label+'.example/token',
      SPLUNK_HOSTNAME:'https://logs.'+label+'.example',APIC_PLATFORM_URL:'https://analytics.'+label+'.example',
      APIC_SPEC_URL_TEMPLATE:'https://management.'+label+'.example/spec/{apiId}'});
    assert.ok(validateRuntime(c));
    const urls:string[]=[];
    const mock:typeof fetch=async(url,init)=>{
      const target=String(url);
      urls.push(target);
      assert.equal(init?.redirect,'error');
      if (target===c.APIC_TOKEN_URL) {
        assert.equal(JSON.parse(String(init.body)).realm,c.APIC_TOKEN_REALM);
        return Response.json({access_token:'private-apic',token_type:'Bearer',expires_in:3600});
      }
      if (target.startsWith(c.APIC_PLATFORM_URL+'/')) {
        assert.equal(new URL(target).searchParams.get('limit'),'25');
        return Response.json({total:0,events:[]});
      }
      if (target===c.APIC_SPEC_URL_TEMPLATE.replace('{apiId}','demo')) return Response.json({openapi:'3.0.1',paths:{}});
      if (target===c.SPLUNK_HOSTNAME+'/services/search/jobs') return Response.json({results:[{index:'api',api_ref:'demo:v1',
        global_transaction_id:id,status_code:500,_raw:'{"errorCode":"DEMO"}'}]});
      assert.equal(target,destination);
      assert.equal(init.method,'POST');
      assert.equal(new Headers(init.headers).get('authorization'),active.LLM_API_KEY);
      assert.equal(JSON.parse(String(init.body)).files.length,2);
      return Response.json({success:true,response:JSON.stringify({summary:'Gateway failure.',probableCause:'Upstream error.',
        confidence:'low',evidence:[{ref:'splunk:1',explanation:'Observed server error.'}],nextSteps:[],missingInformation:[]})});
    };
    const providers=new Providers(c,mock);
    await providers.apiConnectEvents({transactionId:id,...transactionSearchWindow(new Date())});
    await providers.spec('demo');
    const result=await new Analyzer(c,mock).analyzeTransaction({transaction_id:id});
    assert.match(result.analysis,/Gateway failure/);
    assert.equal(urls.length,5);
    assert.equal(urls.at(-1),destination);
  }
});

test('startup rejects invalid configuration and identifies only the parameter',()=>{
  const child=spawnSync(process.execPath,['--import','tsx','src/index.ts'],{encoding:'utf8',timeout:8000,
    env:{PATH:process.env.PATH,...active,LLM_ALLOWED_URL:'https://another.example/private-path'}});
  assert.equal(child.status,1);
  assert.match(child.stdout,/CONFIGURATION_INVALID/);
  assert.match(child.stdout,/LLM_ALLOWED_URL/);
  assert.doesNotMatch(child.stdout+child.stderr,/private-|synthetic-apic|another.example/);
});

test('startup summary uses safe origins and deployment limits without selectors or credentials',()=>{
  const child=spawnSync(process.execPath,['--import','tsx','--input-type=module','-e',
    "import {startRuntime} from './src/runtime.ts'; const s=startRuntime(); s?.once('listening',()=>s.close());"],
    {encoding:'utf8',timeout:10000,env:{PATH:process.env.PATH,...active,PORT:'0',HOST:'127.0.0.1',APIC_PAGE_SIZE:'30'}});
  assert.equal(child.status,0);
  const summary=child.stdout.split('\n').filter(Boolean).map(s=>JSON.parse(s)).find(r=>r.status==='APPLICATION_CONFIGURATION_SUMMARY');
  assert.equal(summary.environment,'test');
  assert.equal(summary.pageSize,30);
  assert.equal(summary.connector,'https://one.example');
  assert.doesNotMatch(child.stdout+child.stderr,/private-|synthetic-apic|path\/connector/);
  assert.throws(()=>validateRuntime(readConfig({...active,APP_ENV:'prod'})),/LLM_MODE/);
});
