import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const checker = fileURLToPath(new URL('./check-change-scope.mjs',import.meta.url));
const code = 'scripts/check-change-scope.mjs', scope = 'docs/change-scope.json';
const registry = 'docs/frozen-baseline.json', allowed = 'src/with spaces.ts', other = 'src/other.ts', fixed = 'src/frozen.ts';
const exception = {changeRequestId:'CR-1',componentId:'FIXED',path:fixed,approvalReference:'OWNER:CR-1:decision-7'};

function fixture(t,configure=()=>{}) {
  const cwd=mkdtempSync(join(tmpdir(),'scope test '));
  t.after(()=>rmSync(cwd,{recursive:true,force:true}));
  const env=Object.fromEntries(Object.entries(process.env).filter(([key])=>!/^GIT_/i.test(key)));
  Object.assign(env,{GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:join(cwd,'absent-config'),GIT_TERMINAL_PROMPT:'0'});
  const git=(...args)=>execFileSync('git',args,{cwd,env,encoding:'utf8',shell:false}).trim();
  const path=file=>join(cwd,file);
  const write=(file,value)=>writeFileSync(path(file),typeof value==='string'?value:JSON.stringify(value));
  const commit=msg=>{git('add','-A');git('commit','-qm',msg);return git('rev-parse','HEAD');};
  git('init','-q','--object-format=sha1');
  git('config','user.name','Synthetic');git('config','user.email','fixture@example.invalid');
  for (const dir of ['docs','scripts','src']) mkdirSync(path(dir));
  for (const file of [allowed,other,fixed,'AGENTS.md']) write(file,'initial\n');
  write(code,readFileSync(checker,'utf8'));
  const base = commit('base');
  const p={schemaVersion:1,taskId:'TASK-1',workPackage:'EXAMPLE',taskStatus:'ACTIVE',developmentState:'ACTIVE',
    baseCommit:base,authorizedPaths:[allowed],intendedScope:['example'],prohibitedChanges:['other files'],
    acceptanceCriteria:['sample passes'],requiredValidation:['synthetic tests'],maxCorrectionCycles:3,
    ownerApprovalReference:'OWNER:TASK-1:decision-1',approvedExceptions:[]};
  const c={componentId:'FIXED',name:'example',workPackage:'EXAMPLE',protectedPaths:[fixed],historicalCommits:[base],
    comparisonCommit:base,snapshotDifferences:[],reviewedCommit:base,acceptedCommit:base,acceptanceStatus:'FROZEN',
    approvalReference:'OWNER:FIXED:decision-2',validationEvidence:['synthetic'],knownLimitations:['fixture']};
  configure(p,c);
  write(scope,p);write(registry,{schemaVersion:1,technicalSnapshotCommit:base,components:[c]});
  const rev=commit('install approved policy');
  function check(pass,pattern,args=['--policy',rev]) {
    const run=spawnSync(process.execPath,[checker,...args],{cwd,env,encoding:'utf8',shell:false});
    const out=run.stdout+run.stderr;
    assert.equal(run.status,pass?0:1,out);
    assert.match(out,pass?/^PASS /m:/^FAIL /m);
    if (pattern) assert.match(out,pattern);
    return out;
  }
  return {path,git,write,commit,check,p,rev};
}

test('exact path containing spaces passes in all layers',t=>{
  const f=fixture(t);
  f.write(allowed,'first');f.commit('allowed');
  f.write(allowed,'second');f.git('add',allowed);f.write(allowed,'third');
  const out=f.check(true,/with spaces/);
  assert.match(out,/staged M/);assert.match(out,/unstaged M/);
});
for (const layer of ['staged','unstaged','committed','untracked']) test('unauthorized '+layer,t=>{
  const f=fixture(t);
  f.write(layer==='untracked'?'src/new file.ts':other,'changed');
  if (layer==='staged') f.git('add',other);
  if (layer==='committed') f.commit('unauthorized');
  f.check(false,layer==='committed'?/other\.ts/:new RegExp('^'+layer+' ','m'));
});
test('changing then restoring across commits still fails',t=>{
  const f=fixture(t); f.write(other,'changed'); f.commit('unapproved');
  f.write(other,'initial\n');f.commit('revert');f.check(false,/other\.ts/);
});
test('unstaged restoration cannot hide staged content',t=>{
  const f=fixture(t);f.write(other,'changed');f.git('add',other);f.write(other,'initial\n');
  assert.match(f.check(false,/^staged M/m),/^unstaged M/m);
});
test('protected file listed without CR fails',t=>{
  const f=fixture(t,p=>p.authorizedPaths.push(fixed)); f.write(fixed,'changed');f.check(false,/Protected by FIXED/);
});
test('explicit path-specific approved exception passes',t=>{
  const f=fixture(t,p=>{p.authorizedPaths.push(fixed);p.approvedExceptions.push(exception);});
  f.write(fixed,'changed');f.check(true,/frozen\.ts/);
});
test('missing exception approval fails',t=>{
  fixture(t,p=>{p.authorizedPaths.push(fixed);p.approvedExceptions.push({...exception,approvalReference:null});}).check(false);
});
test('unauthorized deletion fails',t=>{
  const f=fixture(t);unlinkSync(f.path(other));f.check(false,/unstaged D/);
});
for (const fromAllowed of [true,false]) test('rename checks both paths, allowed source '+fromAllowed,t=>{
  const f=fixture(t);const dest=fromAllowed?'src/new name.ts':allowed;
  if (!fromAllowed) {unlinkSync(f.path(allowed));f.commit('remove allowed');}
  renameSync(f.path(fromAllowed?allowed:other),f.path(dest));f.git('add','-A');
  assert.match(f.check(false,/staged D/),/staged A/);
});
test('type change in the index fails without creating a real symlink',t=>{
  const f=fixture(t);const blob=f.git('rev-parse','HEAD:'+other);
  f.git('update-index','--cacheinfo','120000,'+blob+','+other);
  f.check(false,/staged T/);
});
for (const [name,change] of [
  ['invalid baseline',p=>p.baseCommit='f'.repeat(40)],
  ['missing approval',p=>delete p.ownerApprovalReference],
  ['ambiguous approval',p=>p.ownerApprovalReference='OWNER:TASK-2:other'],
  ['missing frozen approval',(_,c)=>c.approvalReference=null],
  ['missing frozen revision',(_,c)=>c.acceptedCommit=null],
  ['unknown status',(_,c)=>c.acceptanceStatus='OK'],
  ['wildcard path',p=>p.authorizedPaths=['src/**']],
  ['malformed policy',p=>p.schemaVersion=2],
  ['policy self-exception',p=>p.authorizedPaths.push(scope)],
]) test(name,t=>fixture(t,change).check(false));
test('malformed or duplicate JSON fails at the selected revision',t=>{
  const f=fixture(t);
  for (const value of ['{','{"schemaVersion":1,'+JSON.stringify(f.p).slice(1)]) {
    f.write(scope,value);const rev=f.commit('bad JSON');f.check(false,/JSON/,['--policy',rev]);
  }
});
for (const file of [scope,registry,code,'AGENTS.md']) test('untrusted edits cannot authorize '+file,t=>{
  const f=fixture(t);f.write(file,{...f.p,authorizedPaths:[file,other]});f.write(other,'changed');
  f.check(false,/Outside active scope/);
  f.commit('attempt to change controls');f.check(false,/Outside active scope/);
});
test('paused state rejects even allowed production files',t=>{
  const f=fixture(t,p=>p.developmentState='PAUSED');f.check(true);f.write(allowed,'changed');f.check(false);
});
test('paused state admits separately approved governance only',t=>{
  const f=fixture(t,p=>{p.developmentState='PAUSED';p.workPackage='GOVERNANCE';p.authorizedPaths=['AGENTS.md'];});
  f.write('AGENTS.md','changed');f.check(true);f.write(allowed,'changed');f.check(false);
});
test('trusted revision is mandatory and bootstrap is bound to the original base',t=>{
  const f=fixture(t);
  for (const args of [[],['--policy','HEAD'],['--bootstrap']]) f.check(false,undefined,args);
});
