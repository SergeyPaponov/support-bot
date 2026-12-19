// Run after building: node scripts/container-smoke.mjs support-bot:wp7 [non-root-uid]
// All credentials and upstream responses in this harness are synthetic.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, chmodSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';

const image = process.argv[2] ?? 'support-bot:wp7';
const uid = process.argv[3] ?? '1000770001';
assert.match(uid, /^[1-9][0-9]{0,9}$/);
assert.ok(Number(uid) <= 4294967294, 'smoke UID must be a valid non-root UID');
const temp = mkdtempSync(join(tmpdir(), 'support-bot-container-'));
chmodSync(temp, 0o755);
const containers = [];
// Ephemeral TLS material for loopback mocks only, never copied into the image.
const tlsDir = join(temp, 'mock-tls'); mkdirSync(tlsDir, { mode: 0o755 });
chmodSync(tlsDir, 0o755); // A restrictive host umask must not hide the mock CA from the container UID.
const certificate = join(tlsDir, 'cert.pem'), privateKey = join(tlsDir, 'key.pem');
function createMockCertificate() {
  const result = spawnSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
    '-keyout', privateKey, '-out', certificate, '-subj', '/CN=localhost',
    '-addext', 'subjectAltName=IP:127.0.0.1,DNS:localhost'], { encoding: 'utf8', timeout: 15000 });
  if (result.error || result.status !== 0) throw new Error('Could not create ephemeral mock TLS certificate');
  chmodSync(certificate, 0o444); chmodSync(privateKey, 0o444);
}
function docker(args, input) {
  const result = spawnSync('docker', args, { input, encoding: 'utf8', timeout: 90000, maxBuffer: 4 * 1024 * 1024 });
  if (result.error || result.status !== 0) throw new Error(`docker ${args[0]} failed (${result.status}): ${result.error?.message ?? (result.stderr || result.stdout)}`);
  return result.stdout.trim();
}
const env = {
  HOST: '0.0.0.0', PORT: '3000', SERVER_API_KEY: 'wp7-synthetic-server-key-at-least-24',
  SPLUNK_HOSTNAME:'http://127.0.0.1:3999', SPLUNK_TOKEN:'synthetic-splunk-token',
  SPLUNK_INDEX_APIC:'api', SPLUNK_INDEX_ACE:'ace',
  APIC_PLATFORM_URL: 'http://127.0.0.1:3999', APIC_ANALYTICS_SERVICE: 'analytics', APIC_ORG: 'org', APIC_CATALOG: 'catalog',
  APIC_SPEC_URL_TEMPLATE: 'http://127.0.0.1:3999/api/orgs/{org}/drafts/draft-apis/{draft-api-name}/{draft-api-version}/document',
  APIC_TOKEN_URL: 'https://127.0.0.1:4000/api/token', APIC_TOKEN_USERNAME: 'wp-synthetic-user',
  APIC_TOKEN_PASSWORD: 'wp-synthetic-password', APIC_TOKEN_REALM: 'provider/wp-synthetic-idp',
  APIC_TOKEN_CLIENT_ID: 'wp-synthetic-client', APIC_TOKEN_CLIENT_SECRET: 'wp-synthetic-client-secret',
  NODE_EXTRA_CA_CERTS: '/etc/support-bot/mock-auth/cert.pem',
  LLM_URL: 'http://127.0.0.1:3999/{org}/{catalog}/{connector_id}',
  LLM_ORG: 'connector-org', LLM_CATALOG: 'connector-catalog', LLM_CONNECTOR_ID: 'synthetic-connector', LLM_API_KEY: 'wp7-synthetic-llm-token',
  NO_PROXY: '127.0.0.1,localhost,::1',
  LOG_DESTINATION: 'both', LOG_DIR: '/var/log/support-bot',
};
function run(mountedPolicy) {
  const name = 'support-bot-wp7-' + randomUUID().slice(0, 8);
  const args = ['run', '-d', '--name', name, '--user', uid + ':0', '--read-only', '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges', '--memory', '1g', '--cpus', '1',
    '--tmpfs', '/var/log/support-bot:rw,nosuid,noexec,size=33554432,mode=1777',
    '--mount', `type=bind,src=${tlsDir},dst=/etc/support-bot/mock-auth,readonly`];
  for (const [key, value] of Object.entries(env)) args.push('-e', `${key}=${value}`);
  if (mountedPolicy) args.push('--mount', `type=bind,src=${mountedPolicy},dst=/etc/support-bot/sanitization-policy.json,readonly`,
    '-e', 'DATA_POLICY_FILE=/etc/support-bot/sanitization-policy.json');
  args.push(image);
  containers.push(name); docker(args); return name;
}
// This code is passed on stdin, never copied into the production image.
const fixture = String.raw`
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createServer as createTlsServer } from 'node:https';
import { once } from 'node:events';
import { accessSync, constants, existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { buildDiagnosticContext } from './dist/src/sanitization/context-builder.js';
import { loadPolicy } from './dist/src/sanitization/policy.js';

assert.equal(process.getuid(), ${uid});
assert.equal(Number(process.versions.node.split('.')[0]), 24);
assert.throws(() => accessSync('/opt/support-bot', constants.W_OK));
accessSync(process.env.LOG_DIR, constants.W_OK);
for (const path of ['.env', '.npmrc', '.git', 'src', 'test', 'dist/test', 'node_modules/typescript', 'node_modules/tsx', '/run/secrets/proxy_ca'])
  assert.equal(existsSync(path), false, path + ' must not be in the runtime filesystem');
const builtIn = JSON.parse(readFileSync('./config/sanitization-policy.json', 'utf8'));
assert.equal(builtIn.version, 1);
const policy = loadPolicy(process.env.DATA_POLICY_FILE);
const external = !!process.env.DATA_POLICY_FILE;
assert.equal(policy.freeText, external ? 'exclude' : 'classify');

const input = {transaction_id:'tx-wp7'};
const raw = 'AB-12#C';
const sample = {global_transaction_id:input.transaction_id,transaction_id:'api-local',api_ref:'api-wp7:1.0.0',
  org_name:'org',catalog_name:'catalog',status_code:400,method:'POST',operation_path:'/payments',
  request_content_type:'application/json',request_body:{accountNumber:raw},message:'pattern validation error'};
const schema = {openapi:'3.0.3',info:{version:'1.0.0','x-ibm-name':'api-wp7'},paths:{'/payments':{post:{requestBody:{content:{'application/json':{schema:{type:'object',properties:{accountNumber:{type:'string',maxLength:3,pattern:'^[A-Z]{2}-[0-9]{2}[A-Z]$'}}}}}}}}}};
let searches = 0, analytics = 0, completions = 0, authCalls = 0, documentCalls = 0;
const dynamicToken = 'wp-synthetic-dynamic-access-token';
const authentication = createTlsServer({ key: readFileSync('/etc/support-bot/mock-auth/key.pem'),
  cert: readFileSync('/etc/support-bot/mock-auth/cert.pem') }, async (req,res) => {
  try {
    let text=''; for await(const chunk of req) text+=chunk;
    assert.equal(req.method,'POST'); assert.equal(req.url,'/api/token');
    assert.equal(req.headers['content-type'],'application/json'); assert.equal(req.headers['accept-encoding'],'*');
    assert.deepEqual(JSON.parse(text),{username:process.env.APIC_TOKEN_USERNAME,password:process.env.APIC_TOKEN_PASSWORD,
      realm:process.env.APIC_TOKEN_REALM,client_id:process.env.APIC_TOKEN_CLIENT_ID,
      client_secret:process.env.APIC_TOKEN_CLIENT_SECRET,grant_type:'password'});
    authCalls++;res.setHeader('Content-Type','application/json');
    res.end(JSON.stringify({access_token:dynamicToken,token_type:'Bearer',expires_in:28800,
      marker:'private-auth-body-must-not-be-logged',refresh_token:'private-refresh-never-used'}));
  } catch {res.statusCode=500;res.end('{"error":"mock authentication assertion failed"}');}
});
authentication.listen(4000,'127.0.0.1'); await once(authentication,'listening');
const upstream = createServer(async (req, res) => {
  try {
    let text = '';
    for await (const chunk of req) text += chunk;
    res.setHeader('Content-Type','application/json');
    if(req.url.startsWith('/analytics/')||req.url.startsWith('/api/orgs/')) assert.equal(req.headers.authorization,'Bearer '+dynamicToken);
    if (req.url==='/services/search/jobs') {
      assert.equal(req.method,'POST');
      assert.equal(req.headers.authorization,'Bearer '+process.env.SPLUNK_TOKEN);
      const form = new URLSearchParams(text);
      assert.equal(Number(form.get('latest_time'))-Number(form.get('earliest_time')),14*86400);
      assert.ok(form.get('search').startsWith('search (index=api OR index=ace) "tx-wp7"'));
      assert.ok(form.get('search').includes('eval _raw = if(is_error=1, _raw, null())'));
      searches++;
      return res.end(JSON.stringify({results:[{index:'api',global_transaction_id:input.transaction_id,
        transaction_id:'api-local',status_code:400,is_error:1,wp2_count:1}]}));
    }
    if (req.url.startsWith('/analytics/')) {
      assert.equal(searches,1); analytics++;
      return res.end(JSON.stringify({total:1,events:[{...sample,datetime:new URL(req.url,'http://localhost').searchParams.get('end')}]}));
    }
    if (req.url.startsWith('/api/orgs/')) {
      assert.equal(req.url, '/api/orgs/org/drafts/draft-apis/api-wp7/1.0.0/document');
      documentCalls++;
      return res.end(JSON.stringify(schema));
    }
    completions++;
    assert.fail('Unexpected connector or other outbound traffic');
  } catch (error) { res.statusCode=500;res.end(JSON.stringify({error:'mock assertion failed'}));console.error(error); }
});
upstream.listen(3999,'127.0.0.1'); await once(upstream,'listening');
const headers={authorization:'Bearer '+process.env.SERVER_API_KEY,'content-type':'application/json'};
try {
  let health;
  for(let i=0;i<50;i++){
    try{health=await fetch('http://127.0.0.1:3000/healthz');if(health.ok)break;}catch{}
    await new Promise(r=>setTimeout(r,100));
  }
  assert.equal(health?.status,200);
  assert.equal((await fetch('http://127.0.0.1:3000/readyz')).status,200);
  assert.equal(authCalls,0,'startup/probes must not authenticate');
  const response=await fetch('http://127.0.0.1:3000/api/analyze',{method:'POST',headers,body:JSON.stringify(input)});
  assert.equal(response.status,200);
  const result=await response.json();
  assert.equal(result.transactionId,input.transaction_id);
  assert.match(result.analysis,/HTTP 400/);
  assert.match(result.analysis,/Failed maxLength/);
  assert.ok(result.warnings.includes('LLM_RELEASE_PENDING'));
  assert.deepEqual(result.sources,{splunk:1,apiConnect:1,specification:'API Connect'});
  assert.equal(searches,1); assert.equal(analytics,1);
  assert.equal('diagnosis' in result,false);
  assert.equal(completions,0);
  // Retain the legacy mounted-policy checks entirely offline.
  const secrets = [dynamicToken,process.env.SPLUNK_TOKEN,process.env.APIC_TOKEN_PASSWORD,process.env.APIC_TOKEN_CLIENT_SECRET,process.env.LLM_API_KEY];
  const built = await buildDiagnosticContext({transactionId:input.transaction_id,apiId:sample.api_ref},
    [{id:'apic:1',source:'api-connect',data:sample}],schema,policy,secrets);
  try {
    const decoded = JSON.stringify(built.context);
    for(const secret of [raw,...secrets]) {
      assert.equal(decoded.includes(secret),false);
      assert.equal(JSON.stringify(result).includes(secret),false);
    }
    const finding = built.context.validationFindings.find(f=>f.constraint==='pattern');
    assert.equal(finding.result,'fail');
    assert.equal(finding.logId,'apic:1');
    assert.equal(finding.observed.shape,external?'UU-DD#U':undefined);
  } finally { built.dispose(); }
  assert.equal(documentCalls,1,'one exact draft document request without catalog discovery');
  assert.equal(authCalls,1,'Analytics and Management must reuse one cached token');
  assert.equal(JSON.stringify(result).includes(raw),false);
  const removed=await fetch('http://127.0.0.1:3000/mcp',{method:'POST',headers,body:'{}'});
  assert.equal(removed.status,404);
  await removed.text();
  await new Promise(r=>setTimeout(r,200));
  const files = readdirSync(process.env.LOG_DIR).filter(n=>/^support-bot\.log(?:\.[1-4])?$/.test(n));
  assert.ok(files.length >= 1 && files.length <= 5);
  let total = 0;
  for (const file of files) {
    const path = process.env.LOG_DIR + '/' + file;
    const size = statSync(path).size; total += size; assert.ok(size <= 5242880);
    const text = readFileSync(path,'utf8');
    for (const line of text.trim().split('\n')) JSON.parse(line);
    for (const secret of [raw,process.env.SPLUNK_TOKEN,dynamicToken,'private-auth-body-must-not-be-logged','private-refresh-never-used',
      process.env.APIC_TOKEN_PASSWORD,process.env.APIC_TOKEN_CLIENT_SECRET,process.env.LLM_API_KEY,process.env.SERVER_API_KEY]) assert.equal(text.includes(secret),false);
  }
  assert.ok(total <= 26214400);
  console.log((external?'Mounted':'Built-in')+' policy: loaded; REST + local validation + dynamic HTTPS authentication + shared token + arbitrary UID/read-only filesystem + masked logs: PASS');
} finally {upstream.closeAllConnections();authentication.closeAllConnections();await Promise.all([
  new Promise(r=>upstream.close(r)),new Promise(r=>authentication.close(r))]);}
`;
try {
  createMockCertificate();
  const inspect = JSON.parse(docker(['image', 'inspect', image]))[0];
  assert.equal(inspect.Config.User, '1001:0');
  assert.deepEqual(inspect.Config.Cmd, ['node', '--use-env-proxy', '--env-file-if-exists=.env', 'dist/src/index.js']);
  const names = inspect.Config.Env.map(s => s.split('=')[0]);
  for (const name of [...Object.keys(env).filter(n => /KEY|TOKEN/.test(n)), 'HTTP_PROXY', 'HTTPS_PROXY', 'NODE_EXTRA_CA_CERTS']) assert.ok(!names.includes(name), 'Runtime credentials/trust/proxy must not be baked into the image');
  for (const external of [false, true]) {
    let policyFile;
    if (external) {
      const policy = JSON.parse(readFileSync(new URL('../config/sanitization-policy.json', import.meta.url), 'utf8'));
      policy.freeText = 'exclude';
      policy.rules.find(r => r.path === '/logs/*/data/request_body/accountNumber').shape = {
        length: true, categories: true, positions: true, separators: ['-', '#'], numericFormat: true, correlate: false,
      };
      policyFile = join(temp, 'policy.json'); writeFileSync(policyFile, JSON.stringify(policy)); chmodSync(policyFile, 0o444);
    }
    const name = run(policyFile);
    console.log(docker(['exec', '-i', name, 'node', '-'], fixture));
    docker(['stop', '--time', '15', name]);
    assert.equal(JSON.parse(docker(['inspect', name]))[0].State.ExitCode, 0, 'SIGTERM shutdown must exit cleanly');
    console.log('SIGTERM shutdown: PASS');
    docker(['rm', name]); containers.splice(containers.indexOf(name), 1);
  }
  const invalid = join(temp, 'invalid-policy.json'); writeFileSync(invalid, '{"version":999}'); chmodSync(invalid, 0o444);
  const name = run(invalid);
  assert.equal(docker(['wait', name]), '1');
  const logs = spawnSync('docker', ['logs', name], { encoding: 'utf8' });
  assert.equal(logs.status, 0);
  const startupFailure = (logs.stdout + logs.stderr).split('\n').filter(Boolean)
    .map(line => { try { return JSON.parse(line); } catch { return {}; } })
    .find(record => record.event === 'startup_failed');
  assert.equal(startupFailure?.errorCode, 'STARTUP_FAILED');
  console.log('Invalid mounted policy: startup rejected, no fallback: PASS');
  console.log('Runtime image metadata and absence of env/source/test/dev dependency/build-CA files: PASS');
} catch (error) {
  for (const name of containers) {
    const state = spawnSync('docker', ['inspect', '--format', '{{json .State}}', name], { encoding: 'utf8' });
    const logs = spawnSync('docker', ['logs', name], { encoding: 'utf8' });
    console.error(state.stdout, logs.stdout, logs.stderr);
  }
  throw error;
} finally {
  for (const name of containers) spawnSync('docker', ['rm', '-f', name], { stdio: 'ignore', timeout: 15000 });
  rmSync(temp, { recursive: true, force: true });
}
