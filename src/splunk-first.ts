import { Registry, category } from './sanitization/protected-values.js';
import { Budget } from './sanitization/formats.js';
import { currentApicTokens } from './apic-auth.js';
import { configuredSecrets, splunkSettings, type Config } from './config.js';
import { ServiceError, type AnalyticsSearchInput, type LogEntry } from './contracts.js';
import type { Providers } from './providers.js';
import type { SplunkRow } from './splunk.js';
import { buildTransactionContext } from './transaction/context-builder.js';
import { object } from './transaction/evidence.js';
import { parseApiReference, transactionApiIdentity } from './api-identity.js';
import type { Policy } from './sanitization/policy.js';
import { normalizeInternal } from './analysis/internal-context.js';
import { analyzeTransaction } from './analysis/error-analysis-engine.js';
import { localValidation, accountMismatch } from './analysis/local-validation.js';

const incomplete = () => new ServiceError('CHAIN_INCOMPLETE','No unambiguous transaction chain',422);
const blocked = () => new ServiceError('INTERNAL_ANALYSIS_BLOCKED','Private evidence could not be inspected safely',422);
const failed = () => new ServiceError('ANALYSIS_FAILED','Deterministic analysis failed',500);
const unavailable = () => new ServiceError('SWAGGER_UNAVAILABLE','API specification unavailable');

// The REST envelope includes a resolved identifier. Check it separately from
// the fixed vocabulary used in the report, including collisions with raw secrets.
function checkIdentity(value:string, snapshot:ReturnType<typeof normalizeInternal>, config:Config, policy:Policy) {
  const guard = new Registry(new Budget(policy));
  try {
    for (const secret of [...configuredSecrets(config), ...currentApicTokens()]) guard.add(secret,'configured');
    const apic = new Set(snapshot.context.apicTransactions.map(a=>a.eventId));
    for (const event of snapshot.view.evidence) for (const fact of event.facts) {
      const key = fact.path.split('/').at(-1)!;
      const kind = category(key);
      const metadata = apic.has(event.eventId) && fact.format==='json' && /^\/raw\/(event\/)?api_(name|ref)$/.test(fact.path);
      if (kind && !(metadata && key==='api_name')) guard.add(fact.value,kind);
      // A typed name:version is not a free-text key/value pair. A credential
      // alias still triggers discovery. Every other fact and all secrets remain in scope.
      const reference = metadata && key==='api_ref' ? parseApiReference(fact.value) : undefined;
      if (typeof fact.value==='string' && (!reference || category(reference.name)==='credential'))
        guard.discover(fact.value);
    }
    if (guard.containsProtected(value)) throw blocked();
  } catch { throw blocked(); }
  finally { guard.clear(); }
}

export async function splunkFirst(config: Config, providers: Providers, search: AnalyticsSearchInput,
  policy: Policy, rules: unknown = []) {
  const settings = splunkSettings.safeParse(config);
  if (!settings.success || settings.data.SPLUNK_INDEX_APIC === settings.data.SPLUNK_INDEX_ACE)
    throw new ServiceError('SPLUNK_CONFIG','Missing or invalid Splunk configuration',500);
  const { SPLUNK_INDEX_APIC, SPLUNK_INDEX_ACE, SPLUNK_MAX_EVENTS, SPLUNK_MAX_RESPONSE_BYTES } = settings.data;
  const mapping = { SPLUNK_INDEX_APIC, SPLUNK_INDEX_ACE, SPLUNK_MAX_EVENTS, SPLUNK_MAX_RESPONSE_BYTES };
  const {transactionId,from,to} = search;
  const warnings = new Set<string>(['LLM_RELEASE_PENDING']);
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
    return buildTransactionContext(rows,transactionId,mapping,'error-details','CHECKED',policy.limits);
  }
  // Preserve multiplicity within each result. Overlapping searches are not independent observations.
  async function discover(id: string) {
    const batch = await providers.splunkEvents({transactionId:id, window:{from,to},mode:'error-details'});
    searched.add(id);
    if (batch.countState==='PARTIAL' || batch.countState==='MISSING') warnings.add('SEARCH_COUNT_UNVERIFIED');
    const counts = new Map<string,number>();
    for (const row of batch) {
      const key = JSON.stringify(row);
      const count = (counts.get(key) ?? 0)+1;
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
  if (!apic.length || apic.some(e=>e.errorIndicators.length && (e.detailAvailability!=='AVAILABLE' ||
      current.context.dataAvailability.apiIdentity!=='OBSERVED'))) {
    let logs: LogEntry[];
    try { logs = await providers.apiConnectEvents(search); }
    catch { throw new ServiceError('ANALYTICS_UNAVAILABLE','API Connect Analytics unavailable'); }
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
      if (matches.length===1 && logs.length===1 && doc.global_transaction_id===transactionId) {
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
  }
  await expand();
  if (current.context.normalizationWarnings.some(w=>w.code==='RAW_LIMIT')) throw blocked();
  if (!current.context.events.some(e=>e.source!=='UNKNOWN')) throw incomplete();

  // WP6 trusted side only. No LLM transport, authorization ticket or raw text reaches REST.
  const snapshot = (() => {
    try { return normalizeInternal(JSON.stringify({results:rows}),transactionId,mapping,policy.limits,[],true); }
    catch { throw blocked(); }
  })();
  const result = (() => {
    try { return analyzeTransaction(snapshot.view,rules); }
    catch { throw failed(); }
  })();
  const apiLogs: LogEntry[] = snapshot.context.apicTransactions.map(({eventId,metadata})=>
    ({id:eventId,source:'api-connect',data:metadata}));
  let apiId = 'UNKNOWN', spec: string|undefined;
  const plan = result.analysisPlan;
  if (result.apiIdentity==='OBSERVED') {
    try {
      const identity = transactionApiIdentity(apiLogs,config);
      apiId = identity.apiRef ?? [identity.name,identity.version].join(':');
      checkIdentity(apiId,snapshot,config,policy);
      if (plan.swagger!=='NOT_REQUIRED') {
        const resolved = await providers.resolveTransactionApi(apiLogs);
        checkIdentity(resolved.apiId,snapshot,config,policy);
        spec = JSON.stringify(await providers.spec(resolved.apiId,resolved.identity));
        apiId = resolved.apiId;
      }
    } catch (error) {
      if (error instanceof ServiceError && error.code==='INTERNAL_ANALYSIS_BLOCKED') throw error;
      if (plan.swagger==='REQUIRED') throw unavailable();
      warnings.add(plan.swagger==='OPTIONAL' ? 'SWAGGER_UNAVAILABLE' : 'API_IDENTITY_UNRESOLVED');
    }
  } else {
    warnings.add('API_IDENTITY_'+result.apiIdentity);
    if (plan.swagger==='REQUIRED') throw unavailable();
  }
  if (apiId!=='UNKNOWN') checkIdentity(apiId,snapshot,config,policy);
  const validation = await localValidation(snapshot,plan,spec,policy.limits).catch(()=>{throw failed();});
  if (validation.limitation) warnings.add(validation.limitation);
  for (const code of result.limitations) {
    warnings.add(code);
    if (/^(NO_APIC|NO_ACE|MISSING_|CORRELATION_|UNVERIFIED_|UNCERTAIN_|LOCAL_DETAILS|UNKNOWN_)/.test(code))
      warnings.add('CHAIN_INCOMPLETE');
  }
  const analysis = [
    '### '+result.outcome,
    ...result.observations.map(o=>'- '+o.eventType+(o.httpStatus ? ' HTTP '+o.httpStatus : '')+' ('+ref(o.eventId)+')'),
    ...result.diagnoses.map(d=>'- '+d.category+' ('+ref(d.eventId)+', '+d.categoryConfidence+')'),
    ...(accountMismatch(snapshot) ? ['- ACCOUNT_IDENTIFIER_MISMATCH'] : []),
    '- '+plan.strategy,
    '- Contract validation '+validation.status,
    ...validation.findings.filter(f=>f.result==='fail').map(f=>'- Failed '+f.constraint),
  ].join('\n');
  return {transactionId,apiId,analysis,sources:{splunk,apiConnect:analytics,
    specification:spec ? 'API Connect' : plan.swagger==='NOT_REQUIRED' ? 'Not required' : 'Unavailable'},warnings:[...warnings]};
}
