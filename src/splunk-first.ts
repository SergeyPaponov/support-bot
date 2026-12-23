import { startTask, skipTask, observeStep } from './observability/tracing.js';
import { beginFinalAnalysis } from './llm/private-analysis.js';
import type { Fetch } from './http.js';
import { getLogger } from './observability/context.js';
import { Dispatcher } from './sanitization/transaction-policy.js';
import { category, Registry } from './sanitization/protected-values.js';
import { Budget } from './sanitization/formats.js';
import { currentApicTokens } from './apic-auth.js';
import { configuredSecrets, requireSplunk, type Config } from './config.js';
import { ServiceError, type AnalyticsSearchInput, type LogEntry } from './contracts.js';
import type { Providers } from './providers.js';
import type { SplunkRow } from './splunk.js';
import { buildTransactionContext } from './transaction/context-builder.js';
import { object } from './transaction/evidence.js';
import { parseApiReference, transactionApiIdentity } from './api-identity.js';
import type { Policy } from './sanitization/policy.js';
import type { normalizeInternal } from './analysis/internal-context.js';
const incomplete = () => new ServiceError('CHAIN_INCOMPLETE','No unambiguous transaction chain',422);
const blocked = () => new ServiceError('INTERNAL_ANALYSIS_BLOCKED','Private evidence could not be inspected safely',422);
const failed = () => new ServiceError('ANALYSIS_FAILED','Deterministic analysis failed',500);
const unavailable = () => new ServiceError('SWAGGER_UNAVAILABLE','API specification unavailable');

function diagnostic(functionName:string,errorCode:string) {
  getLogger()?.emit('warn','DIAGNOSTIC',{module:'splunk-first',functionName,errorCode});
}

// Discover protected values once, only when an identifier could leave the trusted analysis.
function collectDisclosureEvidence(snapshot:ReturnType<typeof normalizeInternal>,guard:Dispatcher) {
  if (snapshot.view.partial) return false;
  const budget=guard.budget;
  for (const event of snapshot.context.events) {
    if (event.source==='UNKNOWN') return false;
    const row = snapshot.evidence.original(event.id)!;
    const parts = typeof row._raw==='string' ? [row._raw] : row._raw ?? [];
    const docs = snapshot.evidence.parsed(event.id);
    if (parts.length!==docs.length || (event.errorIndicators.length && !parts.length)) return false;
    for (const part of parts) budget.input(part);
    // Apply the same narrow selector exclusions to raw and projected APIC data.
    const discoveryData = (data:Record<string,unknown>) => {
      if (event.source==='APIC') {
        const ref = parseApiReference(data.api_ref);
        if (ref && category(ref.name)!=='credential') delete data.api_ref;
        for (const key of ['api_name','org_name','catalog_name','org_id','catalog_id'])
          if (typeof data[key]==='string' && /^[A-Za-z0-9_.-]+$/.test(data[key])) delete data[key];
      }
      return data;
    };
    for (const doc of docs) guard.collectRaw(discoveryData({...doc}),event.source,[],false);
    const {_raw,latency_info,error_code,error_message,...fields} = row;
    guard.collect(discoveryData({...fields,errorCode:error_code,errorMessage:error_message}),'/metadata','metadata',[]);
    if (latency_info!=null) guard.collect({latency_info},'/latency','latency',[]);
  }
  return !guard.incomplete;
}

// Physical coordinates establish multiplicity, but do not imply equal evidence.
function hasCoordinates(row:SplunkRow) {
  return typeof row._cd==='string' && !!row._cd && typeof row.index==='string' &&
    (typeof row._bkt==='string' && !!row._bkt || typeof row.splunk_server==='string' && !!row.splunk_server);
}

function eventKey(row:SplunkRow) {
  const canonical = Object.entries(row).sort(([a],[b])=>a<b ? -1 : a>b ? 1 : 0).map(([key,value])=>[key,
    Array.isArray(value) && key!=='_raw' && key!=='latency_info' ? [...value].sort() : value]);
  return JSON.stringify(canonical,(_key,v)=>v && typeof v==='object' && !Array.isArray(v)
    ? Object.fromEntries(Object.keys(v).sort().map(k=>[k,v[k]])) : v);
}

export async function splunkFirst(config: Config, providers: Providers, search: AnalyticsSearchInput,
  policy: Policy, rules: unknown = [], fetcher:Fetch = fetch) {
  const { SPLUNK_INDEX_APIC, SPLUNK_INDEX_ACE, SPLUNK_MAX_EVENTS, SPLUNK_MAX_RESPONSE_BYTES } = requireSplunk(config);
  const mapping = { SPLUNK_INDEX_APIC, SPLUNK_INDEX_ACE, SPLUNK_MAX_EVENTS, SPLUNK_MAX_RESPONSE_BYTES };
  const {transactionId,from,to} = search;
  const warnings = new Set<string>(['LLM_RELEASE_PENDING']);
  const task=(name:string)=>startTask('splunk-first','splunkFirst',name);
  const skip=(name:string,reason:string)=>skipTask('splunk-first','splunkFirst',name,reason);
  const rows: SplunkRow[] = [];
  const analyticsRefs = new Map<string,string>();
  const ref = (id:string)=>analyticsRefs.get(id) ?? id;
  const searched = new Set<string>();
  const seen = new Map<string,number>();
  let bytes = 0, splunk = 0;
  function append(row: SplunkRow) {
    if (rows.length >= SPLUNK_MAX_EVENTS)
      throw new ServiceError('LOG_LIMIT_EXCEEDED','Combined transaction exceeds event limit',422);
    bytes += Buffer.byteLength(JSON.stringify(row))+1;
    if (bytes > SPLUNK_MAX_RESPONSE_BYTES) throw blocked();
    rows.push(row);
  }
  function chain() {
    return observeStep('splunk-first','chain','CORRELATION',()=>
      buildTransactionContext(rows,transactionId,mapping,'error-details','CHECKED',policy.limits,config.APIC_TRANSACTION_FIELD==='transaction_id'));
  }
  // Preserve multiplicity within each result. Overlapping searches are not independent observations.
  async function discover(id: string) {
    const batch = await providers.splunkEvents({transactionId:id, window:{from,to},mode:'error-details'});
    searched.add(id);
    if (batch.countState==='PARTIAL' || batch.countState==='MISSING') warnings.add('SEARCH_COUNT_UNVERIFIED');
    const counts = new Map<string,number>();
    for (const row of batch) {
      const key = eventKey(row);
      const count = hasCoordinates(row) ? 1 : (counts.get(key) ?? 0)+1;
      counts.set(key,count);
      if (count > (seen.get(key) ?? 0)) {
        append(row);
        splunk++;
        seen.set(key,count);
      }
    }
  }
  await discover(transactionId);
  let current = chain();
  async function expand() {
    // Recompute ownership after each lookup. Conflicting results can revoke a link.
    for (;;) {
      const next = current.searchIds.find(id=>!searched.has(id));
      if (!next) break;
      if (searched.size>=5) { warnings.add('CHAIN_INCOMPLETE'); break; }
      await discover(next);
      current = chain();
    }
  }
  await expand();
  const apic = current.context.events.filter(e=>e.source==='APIC');
  let analytics = 0;
  if (current.context.normalizationWarnings.some(w=>w.code==='RAW_LIMIT')) throw blocked();
  const missingErrorDetails = current.context.events.some(e=>e.errorIndicators.length &&
    (e.detailAvailability!=='AVAILABLE' || current.context.normalizationWarnings.some(w=>
      w.eventId===e.id && (w.code==='OPAQUE_RAW' || w.code==='RAW_LIMIT'))));
  if (!apic.length || current.context.dataAvailability.apiIdentity!=='OBSERVED' || missingErrorDetails) {
    let logs: LogEntry[];
    const complete=task('ANALYTICS_ENRICHMENT');
    try {
      logs = await providers.apiConnectEvents(search);
      complete(logs.length?'completed':'partial',logs.length?undefined:'NO_ANALYTICS_EVENTS');
    }
    catch {
      complete('failed','ANALYTICS_UNAVAILABLE');
      if (!current.context.events.length)
        throw new ServiceError('ANALYTICS_UNAVAILABLE','API Connect Analytics unavailable');
      logs=[];
      warnings.add('ANALYTICS_UNAVAILABLE');
      warnings.add('CHAIN_INCOMPLETE');
    }
    if (!rows.length && !logs.length)
      throw new ServiceError('TRANSACTION_NOT_FOUND','Transaction not found within the last 14 days',404);
    for (const log of logs) {
      const data = object(log.data);
      const doc = object(data.event ?? data);
      // Never promote a local Analytics ID to a global ID. Attach a missing detail
      // only when both sources identify the same individual API transaction.
      const matches = apic.filter(e=>typeof doc.transaction_id==='string' && !!doc.transaction_id &&
        e.api?.transaction_id===doc.transaction_id);
      const previousLength = rows.length;
      const anchor = matches[0];
      const sameScope = config.APIC_TRANSACTION_FIELD==='transaction_id'
        ? doc.transaction_id===transactionId && (!anchor?.globalTransactionId || !doc.global_transaction_id ||
          anchor.globalTransactionId===doc.global_transaction_id)
        : doc.global_transaction_id===transactionId;
      if (matches.length===1 && logs.length===1 && sameScope) {
        const original = rows[matches[0]!.originalPosition]!;
        if (!original._raw) {
          original._raw = JSON.stringify(doc);
          bytes += Buffer.byteLength(original._raw);
          if (bytes > SPLUNK_MAX_RESPONSE_BYTES) throw blocked();
        } else append({index:SPLUNK_INDEX_APIC, _time:String(doc.datetime), _raw:JSON.stringify(doc)});
      } else {
        append({index:SPLUNK_INDEX_APIC, _time:String(doc.datetime), _raw:JSON.stringify(doc)});
      }
      if (rows.length>previousLength) analyticsRefs.set('splunk:'+rows.length,log.id);
      else {
        const id = matches[0]!.id;
        analyticsRefs.set(id,id+' + '+log.id);
      }
      analytics++;
    }
    current = chain();
  } else skip('ANALYTICS_ENRICHMENT','SPLUNK_EVIDENCE_SUFFICIENT');
  await expand();
  if (current.context.normalizationWarnings.some(w=>w.code==='RAW_LIMIT')) throw blocked();
  if (!current.context.events.some(e=>e.source!=='UNKNOWN')) throw incomplete();

  const {snapshot,analysis:result,finish}=(() => {
    try { return beginFinalAnalysis(config,policy,mapping,JSON.stringify({results:rows}),transactionId,rules,fetcher); }
    catch (error) {
      if (error instanceof ServiceError && error.code==='ANALYSIS_FAILED') {
        diagnostic('analyzeTransaction','ANALYSIS_FAILED');
        throw failed();
      }
      diagnostic('normalizeInternal','INTERNAL_ANALYSIS_BLOCKED');
      throw blocked();
    }
  })();
  const apiLogs: LogEntry[] = snapshot.context.apicTransactions.map(({eventId,metadata})=>
    ({id:eventId,source:'api-connect',data:metadata}));
  let apiId = 'UNKNOWN', spec: string|undefined;
  const plan = result.analysisPlan;
  const identityDone=task('API_IDENTITY');
  let swaggerDone:ReturnType<typeof task>|undefined;
  const withhold=(stage:string,code:string)=>{
    identityDone('blocked',code);
    apiId='UNKNOWN';
    warnings.add('IDENTITY_WITHHELD');
    diagnostic(stage,code);
  };
  if (snapshot.context.events.some(e=>e.errorIndicators.length && e.detailAvailability!=='AVAILABLE')) {
    withhold('apiIdentity','IDENTITY_EVIDENCE_INCOMPLETE');
    warnings.add('CHAIN_INCOMPLETE');
  } else if (result.apiIdentity==='OBSERVED') {
    let resolutionFailed=false;
    let stage='transactionApiIdentity';
    let guard:Dispatcher|undefined;
    const tokens=new Registry(new Budget(policy));
    const seenTokens=new Set<string>();
    // Management can acquire new tokens between selector, document and REST checks.
    const permitted=(values:string[])=>{
      for (const token of currentApicTokens()) if (!seenTokens.has(token)) {
        tokens.add(token,'configured');
        seenTokens.add(token);
      }
      return values.every(value=>!!value && !!guard && !guard.containsProtected(value) && !tokens.containsProtected(value));
    };
    try {
      const identity=transactionApiIdentity(apiLogs,config);
      const candidate=identity.apiRef ?? [identity.name,identity.version].join(':');
      stage='identityDisclosure';
      guard=new Dispatcher(policy,new Budget(policy),configuredSecrets(config),config.LOG_ADDITIONAL_SENSITIVE_FIELDS);
      const selectors=[candidate,identity.name,identity.version!,identity.org,identity.catalog,
        ...identity.orgAliases,...identity.catalogAliases];
      if (!collectDisclosureEvidence(snapshot,guard)) withhold(stage,'IDENTITY_EVIDENCE_INCOMPLETE');
      else if (!permitted(selectors)) withhold(stage,'IDENTITY_SELECTOR_WITHHELD');
      else {
        apiId=candidate;
        if (plan.swagger!=='NOT_REQUIRED') {
          stage='resolveTransactionApi';
          const resolved=await providers.resolveTransactionApi(apiLogs);
          stage='managementDisclosure';
          const target=resolved.identity;
          if (!permitted([resolved.apiId,target.name,target.version!,target.org,target.catalog,
            ...target.orgAliases,...target.catalogAliases])) withhold(stage,'IDENTITY_TARGET_WITHHELD');
          else {
            stage='retrieveSwagger';
            swaggerDone=task('SWAGGER_RETRIEVAL');
            spec=JSON.stringify(await providers.spec(resolved.apiId,target));
            swaggerDone('completed');
            apiId=resolved.apiId;
          }
        }
      }
    } catch (error) {
      if (stage==='resolveTransactionApi' && error instanceof ServiceError &&
          (error.code==='API_IDENTITY_AMBIGUOUS' || error.code==='API_IDENTITY_UNRESOLVED')) {
        warnings.add(error.code);
        withhold(stage,error.code);
      } else if (stage==='resolveTransactionApi' || stage==='retrieveSwagger') {
        if (swaggerDone) swaggerDone('failed','SWAGGER_UNAVAILABLE');
        else resolutionFailed=true;
        if (plan.swagger==='REQUIRED') throw unavailable();
        warnings.add('SWAGGER_UNAVAILABLE');
      } else {
        if (stage==='transactionApiIdentity') warnings.add('API_IDENTITY_UNRESOLVED');
        withhold(stage,stage==='transactionApiIdentity'?'API_IDENTITY_UNRESOLVED':'IDENTITY_INSPECTION_FAILED');
      }
    } finally {
      try {
        if (apiId!=='UNKNOWN' && !permitted([apiId])) withhold('restDisclosure','IDENTITY_REST_WITHHELD');
      } catch { withhold('restDisclosure','IDENTITY_INSPECTION_FAILED'); }
      // A Management call may have acquired a token matching the REST identifier.
      if (resolutionFailed) identityDone('failed','SWAGGER_UNAVAILABLE');
      else identityDone('completed');
      guard?.clear();
      tokens.clear();
      seenTokens.clear();
    }
  } else {
    warnings.add('API_IDENTITY_'+result.apiIdentity);
    identityDone('partial','API_IDENTITY_UNRESOLVED');
    if (plan.swagger==='REQUIRED' && config.LLM_MODE!=='test') throw unavailable();
  }
  if (!swaggerDone) skip('SWAGGER_RETRIEVAL',plan.swagger==='NOT_REQUIRED'?'NOT_REQUIRED':
    warnings.has('SWAGGER_UNAVAILABLE')?'RESOLUTION_FAILED':'IDENTITY_UNAVAILABLE');
  if (apiId==='UNKNOWN' && plan.swagger!=='NOT_REQUIRED') warnings.add('SWAGGER_UNAVAILABLE');
  const {validation,mismatch,enrich} = await finish(spec).catch(()=>{
    diagnostic('localValidation','ANALYSIS_FAILED');
    throw failed();
  });
  if (validation.limitation) warnings.add(validation.limitation);
  for (const code of result.limitations) {
    warnings.add(code);
    if (/^(NO_APIC|NO_ACE|MISSING_|CORRELATION_|UNVERIFIED_|UNCERTAIN_|LOCAL_DETAILS|UNKNOWN_)/.test(code))
      warnings.add('CHAIN_INCOMPLETE');
  }
  let supplement='';
  if (config.LLM_MODE==='test') {
    warnings.delete('LLM_RELEASE_PENDING');
    const enriched=task('LLM_ENRICHMENT');
    try {
      getLogger()?.emit('debug','DIAGNOSTIC',{module:'splunk-first',stage:'VERIFIED_ANALYSIS_REUSED'});
      const output=await enrich();
      enriched('completed');
      supplement='\n\n### Supplementary LLM recommendations (unverified hypotheses)\n'+output;
    } catch (error) {
      const code=error instanceof ServiceError && ['LLM_RELEASE_PENDING','LLM_RESPONSE_TOO_LARGE','LLM_FAILED'].includes(error.code)
        ? error.code : 'LLM_OUTBOUND_BLOCKED';
      warnings.add(code);
      enriched(code==='LLM_FAILED'||code==='LLM_RESPONSE_TOO_LARGE'?'failed':'blocked',code);
      const stage=error instanceof ServiceError && error.code==='INTERNAL_ANALYSIS_BLOCKED'
        ? 'LLM_EVIDENCE_UNVERIFIED' : 'LLM_OUTBOUND_BLOCKED';
      if (code==='LLM_OUTBOUND_BLOCKED')
        getLogger()?.emit('warn','LLM_REQUEST_BLOCKED',{module:'llm',errorCode:stage});
    }
  } else {
    for (const stage of ['LLM_ENRICHMENT','LLM_RELEASE','LLM_EVIDENCE','SWAGGER_EXTRACTION','SANITIZATION',
      'OUTBOUND_WIRE','LLM_RELEASE_RECHECK','LLM_REQUEST','LLM_RESPONSE_VALIDATION']) skip(stage,'LLM_DISABLED');
  }
  return observeStep('splunk-first','splunkFirst','REPORT_GENERATION',()=>{
    const analysis = [
      '### '+result.outcome,
      ...result.observations.map(o=>'- '+o.eventType+(o.httpStatus ? ' HTTP '+o.httpStatus : '')+' ('+ref(o.eventId)+')'),
      ...result.diagnoses.map(d=>'- '+d.category+' ('+ref(d.eventId)+', '+d.categoryConfidence+')'),
      ...(mismatch ? ['- ACCOUNT_IDENTIFIER_MISMATCH'] : []),
      '- '+plan.strategy,
      '- Contract validation '+validation.status,
      ...validation.findings.filter(f=>f.result==='fail').map(f=>'- Failed '+f.constraint),
    ].join('\n') + supplement;
    return {transactionId,apiId,analysis,sources:{splunk,apiConnect:analytics,
      specification:spec ? 'API Connect' : plan.swagger==='NOT_REQUIRED' ? 'Not required' : 'Unavailable'},warnings:[...warnings]};
  });
}
