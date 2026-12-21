import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:https';
import { once } from 'node:events';
import { readConfig, validateRuntime } from '../src/config.js';
import { searchSplunk } from '../src/splunk.js';
import { Providers } from '../src/providers.js';
import { ApicTokenManager } from '../src/apic-auth.js';
import { transactionSearchWindow } from '../src/contracts.js';
import { createPrivateAnalysis } from '../src/llm/private-analysis.js';
import { loadPolicy } from '../src/sanitization/policy.js';
import { runWithLogContext } from '../src/observability/context.js';
import { captureLogs } from './operational-fixtures.js';
import { apicAuthConfig } from './apic-fixtures.js';

const mapping={SPLUNK_INDEX_APIC:'api',SPLUNK_INDEX_ACE:'ace'};
const env={...mapping,...apicAuthConfig,SERVER_API_KEY:'test-server-key-at-least-24-chars',
  APIC_PLATFORM_URL:'https://platform.example',APIC_ANALYTICS_SERVICE:'analytics',APIC_ORG:'org',APIC_CATALOG:'cat',
  APIC_SPEC_URL_TEMPLATE:'https://platform.example/spec/{apiId}',SPLUNK_HOSTNAME:'https://127.0.0.1',
  SPLUNK_TOKEN:'private-synthetic-splunk',LOG_DESTINATION:'stdout',LOG_HTTP_BODY:'none'};
const input={transactionId:'synthetic-tls-transaction'};
const debug={...env,APP_ENV:'debug',SPLUNK_TLS_VERIFY:'false'};

test('only explicit local/debug permits a Splunk-only TLS opt-out',async()=>{
  for (const APP_ENV of [undefined,'local','debug','test','dev','prod']) {
    assert.equal(readConfig({...env,APP_ENV}).SPLUNK_TLS_VERIFY,true);
    const parse=()=>readConfig({...debug,APP_ENV});
    if (APP_ENV==='local'||APP_ENV==='debug') assert.ok(validateRuntime(parse()));
    else assert.throws(parse,/SPLUNK_TLS_VERIFY/);
  }
  for (const overrides of [{SPLUNK_CA_FILE:'bundle.pem'},{SPLUNK_HOSTNAME:'http://localhost'},
    {SPLUNK_TLS_VERIFY:'0'},{SPLUNK_TLS_VERIFY:''},{SPLUNK_TLS_VERIFY:'no'}])
    assert.throws(()=>readConfig({...debug,...overrides}),/SPLUNK_TLS_VERIFY/);
  await assert.rejects(searchSplunk({...readConfig(debug),APP_ENV:'prod'},input),{code:'SPLUNK_CONFIG'});
});

test('ephemeral HTTPS server verifies CA trust, hostname, isolation and invalid bundles',async t=>{
  const dir=mkdtempSync(join(tmpdir(),'wp73-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  function certificate(ip:string) {
    const key=join(dir,ip+'.key'), cert=join(dir,ip+'.pem');
    execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=synthetic',
      '-addext','basicConstraints=critical,CA:TRUE','-addext','subjectAltName=IP:'+ip,
      '-keyout',key,'-out',cert],{stdio:'ignore'});
    return {key:readFileSync(key),cert:readFileSync(cert)};
  }
  const valid=certificate('127.0.0.1'),wrong=certificate('127.0.0.2');
  const bundle=join(dir,'bundle.pem');
  writeFileSync(bundle,Buffer.concat([valid.cert,wrong.cert]));
  const calls:string[]=[];
  const server=createServer(valid,(req,res)=>{
    calls.push(req.url!);
    assert.equal(req.method,'POST');
    assert.equal(req.headers.authorization,'Bearer '+env.SPLUNK_TOKEN);
    req.resume();
    res.end('{"results":[]}');
  });
  server.listen(0,'127.0.0.1');
  t.after(()=>{server.closeAllConnections();server.close();});
  await once(server,'listening');
  const address=server.address();
  assert.ok(address && typeof address==='object');
  const origin='https://127.0.0.1:'+address.port;
  const base={...env,SPLUNK_HOSTNAME:origin};
  const trusted=readConfig({...base,SPLUNK_CA_FILE:bundle});
  const logger=captureLogs(), globalTls=process.env.NODE_TLS_REJECT_UNAUTHORIZED;
  await runWithLogContext(logger.logger,async()=>{
    await assert.rejects(searchSplunk(readConfig(base),input),{code:'SPLUNK_TLS'});
    assert.ok(validateRuntime(trusted));
    assert.equal((await searchSplunk(trusted,input)).length,0);
    server.setSecureContext(wrong);
    await assert.rejects(searchSplunk(trusted,input),{code:'SPLUNK_TLS'});
    assert.deepEqual(calls,['/services/search/jobs']);
    const endpoint=origin+'/connector';
    const c=readConfig({...debug,SPLUNK_HOSTNAME:origin,APIC_PLATFORM_URL:origin,APIC_TOKEN_URL:origin+'/token',
      APIC_SPEC_URL_TEMPLATE:origin+'/spec/{apiId}',LLM_URL:endpoint,LLM_ALLOWED_URL:endpoint,
      LLM_MODE:'test',LLM_API_KEY:'private-connector'});
    assert.equal((await searchSplunk(c,input)).length,0);
    assert.equal(process.env.NODE_TLS_REJECT_UNAUTHORIZED,globalTls);
    await assert.rejects(fetch(origin));
    await assert.rejects(new ApicTokenManager(c,fetch).getAccessToken(),{code:'APIC_AUTHENTICATION_FAILED'});
    const providers=new Providers(c,fetch,{getAccessToken:async()=>'synthetic',invalidateToken(){}});
    await assert.rejects(providers.apiConnectEvents({...input,...transactionSearchWindow(new Date())}));
    await assert.rejects(providers.spec('demo'));
    const flow=createPrivateAnalysis({server:c,mapping,policy:loadPolicy()},fetch);
    const handle=await flow.analyze(JSON.stringify({results:[{index:'api',api_ref:'demo:v1',global_transaction_id:input.transactionId,
      status_code:500,_raw:'{"errorCode":"DEMO"}'}]}),input.transactionId);
    await assert.rejects(flow.send(flow.prepare(handle)),{code:'LLM_FAILED'});
    const missing=readConfig({...base,SPLUNK_CA_FILE:join(dir,'missing.pem')});
    assert.throws(()=>validateRuntime(missing),/SPLUNK_CA_FILE/);
    await assert.rejects(searchSplunk(missing,input),{code:'SPLUNK_CONFIG'});
    for (const bad of ['','not PEM',Buffer.concat([valid.cert,valid.key])]) {
      writeFileSync(bundle,bad);
      assert.throws(()=>validateRuntime(trusted),/SPLUNK_CA_FILE/);
      await assert.rejects(searchSplunk(trusted,input),{code:'SPLUNK_CONFIG'});
    }
    assert.deepEqual(calls,['/services/search/jobs','/services/search/jobs']);
  });
  const logs=logger.text();
  for (const reason of ['HOSTNAME_MISMATCH','CERT_CHAIN','CA_INVALID','CA_UNAVAILABLE','ENOENT','LLM_TLS_ERROR'])
    assert.ok(logs.includes(reason),reason);
  assert.doesNotMatch(logs,/BEGIN CERTIFICATE|PRIVATE KEY|private-synthetic-splunk|private-connector|Bearer synthetic/);
});

test('safe diagnostics distinguish transport failures and preserve recognized codes',async()=>{
  const logs=captureLogs();
  for (const [code,reason] of [['CERT_HAS_EXPIRED','CERT_EXPIRED'],['ERR_SSL_WRONG_VERSION_NUMBER','TLS_HANDSHAKE'],
    ['ETIMEDOUT','TIMEOUT'],['UNABLE_TO_VERIFY_LEAF_SIGNATURE','CERT_CHAIN']] as const) {
    await assert.rejects(runWithLogContext(logs.logger,()=>searchSplunk(readConfig(env),input,async()=>{
      throw new Error('sensitive-debug-text',{cause:{code}});
    })),{code:reason==='TIMEOUT'?'SPLUNK_TIMEOUT':'SPLUNK_TLS'});
    const record=logs.allRecords().filter(r=>r.event==='SPLUNK_SEARCH_FAILED').at(-1);
    assert.equal(record.diagnosticCode,code);
    assert.equal(record.reason,reason);
  }
  assert.doesNotMatch(logs.text(),/sensitive-debug-text|private-synthetic-splunk/);
});

test('startup logs a dedicated warning only for explicit debug and rejects unreadable CA',()=>{
  for (const settings of [env,debug,{...env,SPLUNK_CA_FILE:join(tmpdir(),'wp73-absent-secret.pem')}]) {
    const child=spawnSync(process.execPath,['--import','tsx','--input-type=module','-e',
      "import {startRuntime} from './src/runtime.ts'; const s=startRuntime(); s?.once('listening',()=>s.close());"],
      {env:{PATH:process.env.PATH,...settings,PORT:'0'},encoding:'utf8',timeout:15000});
    assert.doesNotMatch(child.stdout+child.stderr,/wp73-absent-secret|private-synthetic-splunk|synthetic-apic/);
    const records=child.stdout.trim().split('\n').map(line=>JSON.parse(line));
    const warnings=records.filter(r=>r.event==='SPLUNK_TLS_VERIFICATION_DISABLED');
    assert.equal(warnings.length,settings===debug?1:0);
    if ('SPLUNK_CA_FILE' in settings) {
      assert.equal(child.status,1);
      assert.match(child.stdout,/CA_UNAVAILABLE/);
    } else {
      assert.equal(child.status,0);
      const summary=records.find(r=>r.status==='SPLUNK_TLS_VALIDATED');
      assert.equal(summary.tlsVerify,settings!==debug);
      assert.equal(summary.customCaConfigured,false);
      if (settings===debug) assert.equal(warnings[0].level,'warn');
    }
  }
});
