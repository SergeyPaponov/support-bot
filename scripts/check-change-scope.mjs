// Run from the repository root. The owner supplies the trusted revision out of band.
import { execFileSync } from 'node:child_process';
import { lstatSync, readFileSync } from 'node:fs';

const snapshot = '01931c1255367e8753379699cb90d4d5fbd61a58';
const registry = 'docs/frozen-baseline.json', scope = 'docs/change-scope.json';
const governance = ['AGENTS.md', registry, scope, 'docs/backlog.md',
  'scripts/check-change-scope.mjs', 'scripts/check-change-scope.test.mjs'];
const bootstrapRef = 'OWNER:GOV-001:Development Governance - Frozen Baseline and Change Scope Control, sections 3-4 and 7-12 (setup only)';
const requireThat = (condition, message) => { if (!condition) throw Error(message); };
const decode = bytes => new TextDecoder('utf-8', {fatal:true, ignoreBOM:true}).decode(bytes);
function git(...args) {
  try {
    return decode(execFileSync('git', ['--no-optional-locks','--no-lazy-fetch','--no-replace-objects',
      '--literal-pathspecs','-c','core.fsmonitor=false','-c','core.hooksPath=','-c','core.ignorestat=false',...args],
      {shell:false,stdio:['ignore','pipe','pipe'],maxBuffer:64*1024*1024}));
  } catch { throw Error('Git failed or invalid UTF-8 in ' + args[0]); }
}
function records(...args) {
  const raw = git(...args);
  if (!raw) return [];
  requireThat(raw.endsWith('\0'),'Truncated Git output');
  return raw.slice(0,-1).split('\0');
}
const checked = new Set();
function commit(id) {
  requireThat(typeof id==='string' && /^[0-9a-f]{40}$/.test(id),'Expected full commit SHA');
  if (!checked.has(id)) {
    requireThat(git('cat-file','-t',id).trim()==='commit','Invalid commit');
    checked.add(id);
  }
  return id;
}
function ancestor(a,b) {
  if (commit(a)!==commit(b)) git('merge-base','--is-ancestor',a,b);
}
function regular(rev,path) {
  const entries = records('ls-tree','-z',rev,'--',path);
  requireThat(entries.length===1 && /^100(644|755) blob /.test(entries[0]),'Missing or nonregular file '+path);
}
function load(path,rev) {
  let text;
  if (rev) {
    regular(rev,path);
    text = git('cat-file','blob',rev+':'+path);
  } else {
    requireThat(lstatSync('docs').isDirectory() && lstatSync(path).isFile(),'Invalid bootstrap policy path');
    text = decode(readFileSync(path));
  }
  const value = JSON.parse(text);
  // Require JSON.stringify spelling, except insignificant whitespace. Duplicate
  // keys (including escaped aliases) must not silently replace earlier values.
  const compact = text.replace(/"(?:[^"\\]|\\.)*"|\s+/g, token=>token.startsWith('"') ? token : '');
  requireThat(JSON.stringify(value)===compact,'Ambiguous or noncanonical JSON in '+path);
  return value;
}
function shape(obj,keys) {
  requireThat(obj && typeof obj==='object' && !Array.isArray(obj) &&
    Object.keys(obj).sort().join(' ')===keys.split(' ').sort().join(' ') &&
    keys.split(' ').every(k=>Object.hasOwn(obj,k)), 'Missing or unexpected policy field');
}
function label(s) {
  requireThat(typeof s==='string' && s.trim()===s && s.length>0 && !/[\r\n\0]/.test(s),'Missing policy text');
}
function id(s) {
  label(s);
  requireThat(/^[A-Z][A-Z0-9_-]*$/.test(s),'Invalid ID');
}
function approval(ref,key) {
  label(ref);
  const prefix = 'OWNER:'+key+':';
  requireThat(ref.startsWith(prefix),'Missing or mismatched approval reference for '+key);
  const evidence = ref.slice(prefix.length);
  label(evidence);
  requireThat(!/^(unknown|none|pending|tbd|todo|null|n\/a|unconfirmed|placeholder)$/i.test(evidence),'Unconfirmed approval');
}
function list(items,validate=label,empty=false) {
  requireThat(Array.isArray(items) && (empty || items.length) && new Set(items).size===items.length,'Missing or duplicate list entries');
  items.forEach(x=>validate(x));
}
function exact(path) {
  label(path);
  requireThat(!/[\\:*?"<>|\[\]\x00-\x1f]/.test(path) &&
    path.split('/').every(p=>p && !/[. ]$/.test(p) && p.toLowerCase()!=='.git'), 'Expected exact relative path');
}
function validate(p,r,head,rev) {
  shape(p,'schemaVersion taskId workPackage taskStatus developmentState baseCommit authorizedPaths intendedScope prohibitedChanges acceptanceCriteria requiredValidation maxCorrectionCycles ownerApprovalReference approvedExceptions');
  shape(r,'schemaVersion technicalSnapshotCommit components');
  requireThat(p.schemaVersion===1 && r.schemaVersion===1 && p.maxCorrectionCycles===3,'Invalid schema or cycle limit');
  id(p.taskId); label(p.workPackage); approval(p.ownerApprovalReference,p.taskId);
  requireThat(['ACTIVE','READY_FOR_OWNER_REVIEW','PAUSED'].includes(p.taskStatus) &&
    ['ACTIVE','PAUSED'].includes(p.developmentState),'Unknown state');
  for (const items of [p.intendedScope,p.prohibitedChanges,p.acceptanceCriteria,p.requiredValidation]) list(items);
  list(p.authorizedPaths,exact);
  const base = p.baseCommit;
  requireThat(new Set(p.authorizedPaths.map(path=>path.toLowerCase())).size===p.authorizedPaths.length,'Ambiguous path casing');
  ancestor(base,rev || head);
  ancestor(r.technicalSnapshotCommit,base);
  const isGov = p.workPackage==='GOVERNANCE';
  for (const path of p.authorizedPaths)
    requireThat(isGov===governance.includes(path),'Separate governance approval required for '+path);
  const frozen = new Map(), ids = new Set();
  list(r.components,c=>{
    shape(c,'componentId name workPackage protectedPaths historicalCommits comparisonCommit snapshotDifferences reviewedCommit acceptedCommit acceptanceStatus approvalReference validationEvidence knownLimitations');
    id(c.componentId); label(c.name); label(c.workPackage);
    requireThat(!ids.has(c.componentId),'Duplicate component');
    ids.add(c.componentId);
    list(c.protectedPaths,exact); list(c.validationEvidence); list(c.knownLimitations);
    list(c.historicalCommits,h=>ancestor(h,r.technicalSnapshotCommit));
    requireThat(c.historicalCommits.includes(c.comparisonCommit),'Unknown comparison commit');
    list(c.snapshotDifferences,label,true);
    const status = c.acceptanceStatus;
    requireThat(['PROPOSED','IN_REVIEW','ACCEPTED','FROZEN','CHANGE_REQUESTED'].includes(status),'Invalid acceptance status');
    if (c.reviewedCommit!==null) ancestor(c.reviewedCommit,base);
    if (status==='PROPOSED' || status==='IN_REVIEW') {
      requireThat(c.acceptedCommit===null && c.approvalReference===null,'Ambiguous candidate approval');
      return;
    }
    approval(c.approvalReference,c.componentId);
    ancestor(c.acceptedCommit,base);
    for (const path of c.protectedPaths) {
      regular(c.acceptedCommit,path);
      const owners = frozen.get(path) || new Set();
      owners.add(c.componentId);
      frozen.set(path,owners);
    }
  });
  const exceptions = new Set();
  list(p.approvedExceptions,e=>{
    shape(e,'changeRequestId componentId path approvalReference');
    id(e.changeRequestId); exact(e.path);
    requireThat(/^CR-[A-Z0-9_-]+$/.test(e.changeRequestId),'Invalid Change Request');
    approval(e.approvalReference,e.changeRequestId);
    id(e.componentId);
    const key = e.componentId+'\0'+e.path;
    requireThat(!exceptions.has(key) && p.authorizedPaths.includes(e.path) &&
      frozen.get(e.path)?.has(e.componentId),'Unscoped or duplicate exception');
    exceptions.add(key);
  },true);
  return {frozen,exceptions};
}
const diffOptions = ['--name-status','-z','--no-renames','--no-ext-diff','--no-textconv','--ignore-submodules=none'];
function changes(...args) {
  const fields = records('diff',...diffOptions,...args);
  requireThat(fields.length%2===0,'Invalid Git diff');
  const result=[];
  for (let i=0;i<fields.length;i+=2) {
    requireThat(/^[ADMT]$/.test(fields[i]),'Unmerged or unsupported change');
    result.push([fields[i],fields[i+1]]);
  }
  return result;
}
function main(args) {
  const boot = args.length===1 && args[0]==='--bootstrap';
  requireThat(boot || (args.length===2 && args[0]==='--policy'),'Use --bootstrap or --policy <owner-approved SHA>');
  requireThat(!git('rev-parse','--show-prefix').trim() && git('rev-parse','--is-inside-work-tree').trim()==='true','Run at repository root');
  const head=commit(git('rev-parse','HEAD').trim());
  const rev=boot ? null : commit(args[1]);
  if (boot) {
    requireThat(head===snapshot && git('branch','--show-current').trim()==='feature/splunk-first-analysis','Bootstrap branch or HEAD mismatch');
  } else {
    ancestor(rev,head);
    regular(rev,'scripts/check-change-scope.mjs');
  }
  const p=load(scope,rev), r=load(registry,rev);
  const {frozen,exceptions}=validate(p,r,head,rev);
  if (boot) {
    requireThat(p.baseCommit===snapshot && r.technicalSnapshotCommit===snapshot &&
      p.taskId==='GOV-001' && p.workPackage==='GOVERNANCE' && p.ownerApprovalReference===bootstrapRef &&
      p.taskStatus==='READY_FOR_OWNER_REVIEW' && p.developmentState==='PAUSED' &&
      p.authorizedPaths.length===governance.length && !p.approvedExceptions.length &&
      r.components.length===11 && r.components.every(c=>c.acceptanceStatus==='PROPOSED'),'Invalid bootstrap scope');
    for (const path of governance) {
      requireThat(lstatSync(path).isFile() && !records('ls-tree','-z',snapshot,'--',path).length,'Bootstrap requires new regular files');
    }
    requireThat(lstatSync('scripts').isDirectory(),'Invalid scripts directory');
  }
  requireThat(records('ls-files','-v','-z').every(s=>s.startsWith('H ')),'Unmerged, sparse or hidden index entries');
  const active = p.taskStatus==='ACTIVE' && (p.developmentState==='ACTIVE' || p.workPackage==='GOVERNANCE');
  const denied=[], seen=new Set();
  function inspect(layer,kind,path,approvedPolicy=false) {
    const desc=layer+' '+kind+' '+JSON.stringify(path);
    console.log(desc);
    seen.add(path);
    if (approvedPolicy) return;
    if (!(boot ? governance.includes(path) : active && p.authorizedPaths.includes(path)))
      denied.push('Outside active scope: '+desc);
    for (const owner of frozen.get(path) || [])
      if (!exceptions.has(owner+'\0'+path)) denied.push('Protected by '+owner+': '+desc);
  }
  for (const c of r.components) if (c.acceptedCommit) {
    for (const [kind,path] of changes(c.acceptedCommit,p.baseCommit,'--',...c.protectedPaths))
      inspect('baseline drift',kind,path);
  }
  // Inspect individual commits too, so a later revert cannot hide a touched path.
  for (const line of git('rev-list','--parents',p.baseCommit+'..'+head).trim().split('\n').filter(Boolean)) {
    const [sha,parent] = line.split(' ');
    requireThat(parent,'Unexpected unrelated history');
    for (const [kind,path] of changes(parent,sha)) {
      // The selected owner-reviewed commit may install the policy itself.
      // No exemption extends to later commits, index or worktree.
      const installed = sha===rev && parent===p.baseCommit && (path===scope || path===registry ||
        (p.baseCommit===snapshot && p.taskId==='GOV-001' && p.ownerApprovalReference===bootstrapRef &&
          p.workPackage==='GOVERNANCE' && governance.includes(path) && kind==='A'));
      inspect(sha,kind,path,installed && !frozen.has(path));
    }
  }
  for (const [kind,path] of changes('--cached',head)) inspect('staged',kind,path);
  for (const [kind,path] of changes()) inspect('unstaged',kind,path);
  for (const path of records('ls-files','--others','--exclude-standard','-z')) inspect('untracked','A',path);
  if (boot) requireThat(governance.every(path=>seen.has(path)),'Missing bootstrap additions');
  requireThat(!denied.length,denied.join('\n'));
  console.log('PASS '+(boot?'bootstrap only':rev)+' '+p.taskId+' '+p.developmentState);
}
try { main(process.argv.slice(2)); }
catch (error) {
  console.error('FAIL '+(error instanceof SyntaxError ? 'Malformed JSON policy' : error.message));
  process.exitCode=1;
}
