import { startTask, skipTask, observeStep } from '../observability/tracing.js';
import { parseApiReference } from '../api-identity.js';
import { record } from '../sanitization/validation.js';
import { contractSources,extractSwaggerContext } from './swagger-context.js';
import { LlmRelease } from './release.js';
import { z } from 'zod';
import { privateEndpoint, type configuredSecrets, type Config } from '../config.js';
import { ServiceError } from '../contracts.js';
import { requestText, type Fetch } from '../http.js';
import { getLogger } from '../observability/context.js';
import { currentApicTokens } from '../apic-auth.js';
import { analyzeTransaction } from '../analysis/error-analysis-engine.js';
import { immutable,normalizeInternal,type InternalSnapshot } from '../analysis/internal-context.js';
import { localValidation,accountMismatch,type Validation } from '../analysis/local-validation.js';
import type { AnalysisResult } from '../analysis/contracts.js';
import { parseStructured } from '../sanitization/structured-json.js';
import { validatePolicy, type Policy } from '../sanitization/policy.js';
import { withDisclosure } from '../sanitization/transaction-sanitizer.js';
import { buildOutbound,permissions } from './context-builder.js';
import { protectAnalysis } from './response-protection.js';
import type { Registry } from '../sanitization/protected-values.js';
import { serializeRequest,checkWire } from './outbound-security-gate.js';

type Server = Partial<Config> & Pick<Config,'LLM_URL'|'LLM_API_KEY'|'LLM_MAX_RESPONSE_BYTES'|'UPSTREAM_TIMEOUT_MS'|
  'LLM_ORG'|'LLM_CATALOG'|'LLM_CONNECTOR_ID'|'LOG_ADDITIONAL_SENSITIVE_FIELDS'> & Parameters<typeof configuredSecrets>[0];
type Options = {
  server:Server; policy:Policy; mapping:{SPLUNK_INDEX_APIC:string;SPLUNK_INDEX_ACE:string;
    SPLUNK_MAX_EVENTS?:number;SPLUNK_MAX_RESPONSE_BYTES?:number;mode?:'error-details'|'full-details'};
  diagnosticsJson?:string; disclosure?:z.input<typeof permissions>;
};
const diagnosticOptions=z.strictObject({rules:z.array(z.unknown()).max(128).default([]),templates:z.array(z.unknown()).max(32).default([])});
const recommendations={
  REVIEW_EVIDENCE:'Review the available observations and missing evidence.',
  CHECK_CONTRACT:'Check the request against the applicable API contract.',
  CHECK_UPSTREAM:'Review upstream observations without assuming causation.',
  ILLUSTRATIVE_CURL:"Illustrative only, not executed: curl '<APPROVED_URL>' -H 'Authorization: Bearer <TOKEN>'",
};
const answer=z.strictObject({recommendations:z.array(z.enum(['REVIEW_EVIDENCE','CHECK_CONTRACT',
  'CHECK_UPSTREAM','ILLUSTRATIVE_CURL'])).min(1).max(4)});
const response=z.strictObject({success:z.literal(true),response:z.string().min(1),
  message:z.string().max(1024).optional(),
  request:z.strictObject({connectorId:z.string().max(256),connectorName:z.string().max(256)}).optional()});

type Summary={analysis:AnalysisResult;validation:Pick<Validation,'status'|'limitation'|'findings'>;
  findings:readonly {findingCode:'ACCOUNT_IDENTIFIER_MISMATCH';result:'OBSERVED'}[]};
type Permit=ReturnType<typeof LlmRelease.requireTest>;
function contractForLLM(snapshot:InternalSnapshot,text:string|undefined,limits:Policy['limits'],validation:Validation,analysis:AnalysisResult) {
  const apic=snapshot.context.apicTransactions;
  const event=apic.length===1?snapshot.context.timeline.find(e=>e.id===apic[0]!.eventId):undefined;
  if (!event || event.statusCertainty!=='CONFIRMED' || (event.httpStatus!==400 && event.httpStatus!==422)) {
    skipTask('llm','contractForLLM','SWAGGER_EXTRACTION','NO_ELIGIBLE_CONFIRMED_STATUS');
    return;
  }
  const started=performance.now(),documentBytes=Buffer.byteLength(text??'');
  function log(stage:string,errorCode?:string,contextBytes=0) {
    getLogger()?.emit(errorCode?'warn':'debug','DIAGNOSTIC',{module:'llm',functionName:'extractSwaggerContext',
      stage,errorCode,documentBytes,contextBytes,taskName:'SWAGGER_EXTRACTION',
      outcome:errorCode?'partial':stage.endsWith('_STARTED')?'started':'completed',durationMs:performance.now()-started});
  }
  const unavailable=(code:string)=>{
    log(code==='SWAGGER_REFERENCE_UNRESOLVED'?code:'SWAGGER_CONTEXT_UNAVAILABLE',code);
    return undefined;
  };
  log('SWAGGER_EXTRACTION_STARTED');
  if (!text) return unavailable('SWAGGER_DOCUMENT_MISSING');
  try {
    if (documentBytes>128000) return unavailable('SWAGGER_DOCUMENT_TOO_LARGE');
    const docs=snapshot.evidence.parsed(event.id),doc=docs[0],m=apic[0]!.metadata;
    const spec=parseStructured(text,false,limits.maxDepth,limits.maxNodes);
    if (!record(spec)||!record(spec.info)||!m||!doc||docs.length!==1||snapshot.limited(event.id)||
        record(doc.event)||analysis.apiIdentity!=='OBSERVED'||analysis.analysisPlan.swagger==='NOT_REQUIRED'||
        snapshot.context.normalizationWarnings.some(w=>w.eventId===event.id && w.code==='OPAQUE_RAW'))
      return unavailable('SWAGGER_EVIDENCE_UNVERIFIED');
    const ref=parseApiReference(m.api_ref);
    const consistent=(expected:unknown,values:unknown[])=>typeof expected==='string' && !!expected &&
      values.includes(expected) && values.every(v=>v===undefined||v===expected);
    if ((m.api_ref!==undefined&&!ref)||!consistent(spec.info['x-ibm-name'],[m.api_name,ref?.name])||
        !consistent(spec.info.version,[m.api_version,ref?.version])) return unavailable('SWAGGER_IDENTITY_UNVERIFIED');
    const methods=[m.request_method,m.http_method,doc.method,doc.request_method,doc.http_method];
    const method=methods.find(v=>v!==undefined),path=doc.operation_path??doc.uri_path;
    if (typeof method!=='string'||methods.some(v=>v!==undefined &&
        (typeof v!=='string'||v.toLowerCase()!==method.toLowerCase()))||
        typeof path!=='string'||path.length>256||(doc.uri_path!==undefined&&typeof doc.uri_path!=='string'))
      return unavailable('SWAGGER_OPERATION_UNRESOLVED');
    const context=extractSwaggerContext(spec,{method,path,uri:doc.uri_path,statusCode:event.httpStatus,reportErrors:true});
    if (!context) return unavailable('SWAGGER_CONTEXT_UNRESOLVED');
    log('SWAGGER_OPERATION_RESOLVED');
    // Local validation already verified JSON media for direct schema pointers.
    // For templates and references require a single explicit media source.
    let media:string;
    if (!validation.structure) {
      if ((validation.limitation && validation.limitation!=='OPERATION_UNRESOLVED')||
          doc.request_http_headers!==undefined||typeof doc.request_content_type!=='string'||
          doc.request_body===undefined||doc.request_body===''||
          !/^[a-z0-9.+-]+\/[a-z0-9.+-]+$/i.test(doc.request_content_type))
        return unavailable('SWAGGER_STRUCTURE_UNVERIFIED');
      media=doc.request_content_type.toLowerCase();
    } else media='application/json';
    const contract=contractSources(context,spec,method,event.httpStatus,media);
    if (!contract || (validation.structure && contract.typePath!==validation.structure.typePath))
      return unavailable('SWAGGER_STRUCTURE_UNVERIFIED');
    const bytes=Buffer.byteLength(JSON.stringify(context));
    if (bytes>128000) return unavailable('SWAGGER_CONTEXT_TOO_LARGE');
    log('SWAGGER_EXTRACTION_COMPLETED',undefined,bytes);
    return {...contract,documentBytes,contextBytes:bytes};
  } catch (error) {
    return unavailable(error instanceof ReferenceError || error instanceof URIError ? 'SWAGGER_REFERENCE_UNRESOLVED' :
      error instanceof RangeError ? 'SWAGGER_LIMIT_EXCEEDED':'SWAGGER_EXTRACTION_FAILED');
  }
}

type State={permit?:Permit;snapshot:InternalSnapshot;summary:Summary;contract:ReturnType<typeof contractForLLM>;tokens:string[]};
declare const internal:unique symbol, approved:unique symbol;
export type InternalAnalysisResult={readonly [internal]:true};
export type ApprovedRequest={readonly [approved]:true};
const ticket=<T>()=>Object.freeze(Object.create(null)) as T;
const failure=(code='OUTBOUND_BLOCKED')=>new ServiceError(code,'Private analysis unavailable');
// Only trusted bootstrap code supplies settings and transport. No per-request overrides.
export function createPrivateAnalysis(options:Options,fetcher:Fetch) {
  return privateFlow(options,fetcher);
}

type Verified={snapshot:InternalSnapshot;analysis:AnalysisResult;validation:Validation;mismatch:boolean};

// Only this module can bind computed findings to a transport session. The caller
// selects the specification after classification, never the validation result.
export function beginFinalAnalysis(server:Config,policy:Policy,mapping:Options['mapping'],
  text:string,id:string,rules:unknown,fetcher:Fetch) {
  const options={server:Object.freeze({...server}),mapping:Object.freeze({...mapping}),
    policy:immutable(validatePolicy(policy))};
  const snapshot=observeStep('analysis','normalizeInternal','NORMALIZATION',()=>
    normalizeInternal(text,id,options.mapping,options.policy.limits,[],options.server.APIC_TRANSACTION_FIELD));
  let analysis:AnalysisResult;
  try { analysis=observeStep('analysis','analyzeTransaction','DETERMINISTIC_ANALYSIS',()=>
    immutable(analyzeTransaction(snapshot.view,rules))); }
  catch { throw failure('ANALYSIS_FAILED'); }
  let finalized=false;
  async function finish(spec?:string) {
    if (finalized) throw failure();
    finalized=true;
    const validated=analysis.analysisPlan.swagger==='NOT_REQUIRED' ? undefined :
      startTask('analysis','localValidation','CONTRACT_VALIDATION');
    let validation:Validation;
    try {
      validation=await localValidation(snapshot,analysis.analysisPlan,spec,options.policy.limits);
      if (validated) validated(validation.limitation?'partial':'completed',
        validation.limitation ?? validation.status);
      else skipTask('analysis','localValidation','CONTRACT_VALIDATION','NOT_REQUIRED');
    } catch (error) {
      validated?.('failed','ANALYSIS_FAILED');
      throw error;
    }
    const mismatch=accountMismatch(snapshot);
    let consumed=false;
    async function enrich() {
      if (consumed || options.server.LLM_MODE!=='test') throw failure();
      consumed=true;
      // Count failures at their owning stage only. Later stages report their own rejections.
      let flow:ReturnType<typeof privateFlow>;
      try { flow=privateFlow(options,fetcher,{snapshot,analysis,validation,mismatch}); }
      catch (error) {
        getLogger()?.metrics.blockLlm();
        throw error;
      }
      const handle=await flow.analyze(text,id,spec);
      return flow.send(flow.prepare(handle));
    }
    return Object.freeze({validation:immutable({status:validation.status,limitation:validation.limitation,
      findings:validation.findings}),mismatch,enrich});
  }
  return Object.freeze({snapshot,analysis,finish});
}

function privateFlow(options:Options,fetcher:Fetch,verified?:Verified) {
  const server=Object.freeze({...options.server});
  let url:string;
  try { url=privateEndpoint(server); } catch { throw failure(); }
  const testMode=server.LLM_MODE==='test';
  const timeout=z.number().int().min(100).max(120000).parse(testMode ? server.LLM_TIMEOUT_MS : server.UPSTREAM_TIMEOUT_MS);
  const maximum=z.number().int().min(1).max(2097152).parse(server.LLM_MAX_RESPONSE_BYTES);
  const policy=verified ? options.policy : immutable(validatePolicy(options.policy));
  const mapping=Object.freeze({...options.mapping});
  const allow=permissions.parse(options.disclosure ?? {});
  const json=options.diagnosticsJson ?? '{}';
  if (typeof json!=='string' || Buffer.byteLength(json)>128000) throw failure();
  const diagnostics=diagnosticOptions.parse(parseStructured(json,false,12,12000));
  const sessions=new WeakMap<InternalAnalysisResult,State>();
  type Pending={permit?:Permit;body:string; guard:Registry; refs:Set<string>};
  const requests=new WeakMap<ApprovedRequest,Pending>();

  function authorize(stage:string) {
    const done=startTask('llm','requireTest',stage);
    try {
      const permit=LlmRelease.requireTest(server,policy);
      done('completed');
      return permit;
    } catch (error) {
      getLogger()?.metrics.blockLlm();
      done('blocked','LLM_RELEASE_PENDING');
      throw error;
    }
  }

  async function analyze(text:string,id:string,spec?:string):Promise<InternalAnalysisResult> {
    const permit=testMode ? authorize('LLM_RELEASE') : undefined;
    const evidence=startTask('llm','analyze','LLM_EVIDENCE');
    try {
      if (permit && (server.SPLUNK_INDEX_APIC!==mapping.SPLUNK_INDEX_APIC ||
          server.SPLUNK_INDEX_ACE!==mapping.SPLUNK_INDEX_ACE || !permit.field || permit.endpoint!==url)) throw failure();
      const mode=permit?.field ?? false;
      if (verified && (!permit || mode!==server.APIC_TRANSACTION_FIELD)) throw failure();
      const snapshot=verified?.snapshot ?? normalizeInternal(text,id,mapping,policy.limits,permit ? [] : diagnostics.templates,mode);
      const analysis=verified?.analysis ?? analyzeTransaction(snapshot.view,diagnostics.rules);
      const validation=verified?.validation ?? await localValidation(snapshot,analysis.analysisPlan,spec,policy.limits);
      const summary=immutable<Summary>({analysis,validation:{status:validation.status,
        limitation:validation.limitation,findings:validation.findings},
        findings:(verified?.mismatch ?? accountMismatch(snapshot))?[{findingCode:'ACCOUNT_IDENTIFIER_MISMATCH',result:'OBSERVED'}]:[]});
      const handle=ticket<InternalAnalysisResult>();
      // The WP6 sanitizer requires explicit global ownership. A local anchor
      // may use its observed bridge only if a second normalization proves
      // exactly the same event membership. Never rewrite transaction fields.
      let disclosure=snapshot;
      if (mode==='transaction_id') {
        const bridge=snapshot.context.events.find(e=>e.api?.transaction_id===id)?.globalTransactionId;
        if (typeof bridge!=='string') throw failure();
        disclosure=normalizeInternal(text,bridge,mapping,policy.limits,[],'global_transaction_id');
        const ids=(s:InternalSnapshot)=>s.context.events.map(e=>e.id).join(',');
        if (ids(snapshot)!==ids(disclosure)) throw failure();
      }
      // WP6 projects confirmed events only. Restrict partial membership to
      // technical timeline data and never promote an unverified row.
      if (permit && !disclosure.context.events.length) throw failure();
      if (permit && (disclosure.context.unverifiedEvents.length || disclosure.context.excludedEvents.length))
        permit.disclosure=permissions.parse({});
      const tokens=[...currentApicTokens()];
      if (permit) {
        // Protect the credential separately when Authorization includes a scheme.
        tokens.push(id,server.LLM_API_KEY.replace(/^[^ ]+ +/,''));
        for (const event of disclosure.context.events) {
          const row=disclosure.evidence.original(event.id)!;
          for (const field of [row.common_transaction_id,row['common-transaction-id'],row.transaction_id]) {
            for (const value of Array.isArray(field) ? field : [field])
              if (value!=null && value!=='') tokens.push(String(value));
          }
        }
      }
      sessions.set(handle,{permit,snapshot:disclosure,summary,contract:contractForLLM(snapshot,spec,policy.limits,validation,analysis),tokens});
      evidence('completed');
      const settle=getLogger()?.settleOutput;
      if (settle) await settle();
      return handle;
    } catch {
      evidence('blocked','LLM_EVIDENCE_UNVERIFIED');
      getLogger()?.metrics.blockLlm();
      throw failure('INTERNAL_ANALYSIS_BLOCKED');
    }
  }

  function inspect(handle:InternalAnalysisResult) {
    const state=sessions.get(handle);
    if (!state) throw failure();
    return state.summary;
  }

  function prepare(handle:InternalAnalysisResult):ApprovedRequest {
    const started=performance.now();
    const logger=getLogger();
    const state=sessions.get(handle);
    sessions.delete(handle);
    let guard:Registry|undefined;
    let stage='DISCLOSURE_PROJECTION';
    let sanitize:ReturnType<typeof startTask>|undefined;
    let wire:ReturnType<typeof startTask>=()=>{};
    try {
      if (!state) throw failure();
      const {snapshot,summary,contract,tokens,permit}=state;
      sanitize=startTask('llm','prepare','SANITIZATION');
      const pending=withDisclosure({policy,config:server,tokens,context:snapshot.context,evidence:snapshot.evidence},
        (safe,scan,retain)=>{
          sanitize?.(safe.sanitizationReport.detailsWithheld?'partial':'completed',
            safe.sanitizationReport.detailsWithheld?'DETAILS_WITHHELD':undefined);
          stage='CONTEXT_PROJECTION';
          const docs=buildOutbound(safe,snapshot.view,summary.analysis,summary.validation,contract,!!summary.findings.length,policy,permit?.disclosure ?? allow);
          if (contract && !docs[1].available) logger?.emit('warn','DIAGNOSTIC',{module:'llm',functionName:'buildOutbound',
            stage:'SWAGGER_CONTEXT_WITHHELD',errorCode:'SPEC_DISCLOSURE_RESTRICTED',
            documentBytes:contract.documentBytes,contextBytes:contract.contextBytes,durationMs:performance.now()-started});
          // Also pre-screen the fixed phrases for legacy connector replies.
          stage='STATIC_RECOMMENDATIONS';
          scan(JSON.stringify(recommendations));
          stage='OUTBOUND_WIRE';
          wire=startTask('llm','prepare',stage);
          const body=checkWire(serializeRequest(docs,maximum),docs,scan,maximum);
          wire('completed');
          stage='RESPONSE_GUARD';
          guard=retain();
          // Include withheld diagnostic strings even when their key was not a known credential alias.
          const visible=new Set(docs[0].details?.map(d=>d.value));
          for (const event of snapshot.view.evidence) for (const f of event.facts) {
            if (typeof f.value==='string' && f.value.length>=4 && !visible.has(f.value) &&
                !/\/(?:method|request_method|http_method|request_content_type|status_code|log_level)$/.test(f.path))
              guard.add(f.value,'identifier');
          }
          const refs=new Set([...docs[0].timeline.map(e=>e.id),...docs[0].evidence.map(e=>e.ref)]);
          return {body,guard,refs,permit};
        });
      const request=ticket<ApprovedRequest>();
      logger?.emit('info','LLM_GATE_DECISION',{module:'llm',functionName:'prepare',stage:'OUTBOUND_WIRE',outcome:'completed',status:'APPROVED',
        eventCount:snapshot.view.timeline.length,durationMs:performance.now()-started});
      requests.set(request,pending);
      return request;
    } catch {
      guard?.clear();
      logger?.metrics.blockLlm();
      logger?.emit('debug','DIAGNOSTIC',{module:'llm',functionName:'prepare',stage,
        reasonCode:'OUTBOUND_BLOCKED',durationMs:performance.now()-started});
      if (stage==='DISCLOSURE_PROJECTION') sanitize?.('blocked','SANITIZATION_REJECTED');
      if (stage==='OUTBOUND_WIRE') wire('blocked','OUTBOUND_BLOCKED');
      logger?.emit('warn','LLM_GATE_DECISION',{module:'llm',functionName:'prepare',stage:'OUTBOUND_DISCLOSURE',outcome:'blocked',status:'BLOCKED',
        errorCode:'OUTBOUND_BLOCKED',durationMs:performance.now()-started});
      throw failure();
    } finally { if (state) state.tokens.length=0; }
  }

  async function send(request:ApprovedRequest) {
    const pending=requests.get(request);
    requests.delete(request);
    if (!pending) {
      getLogger()?.metrics.blockLlm();
      throw failure();
    }
    const {body,guard,refs,permit}=pending;
    const logger=getLogger();
    const started=performance.now();
    let status:number|undefined;
    let reason='LLM_CONNECTOR_UNAVAILABLE';
    let finishRequest:ReturnType<NonNullable<typeof logger>['metrics']['llm']>|undefined;
    let validated:ReturnType<typeof startTask>|undefined;
    let tooLarge=false;
    try {
      if (permit) authorize('LLM_RELEASE_RECHECK');
      else LlmRelease.requireApproval(fetcher,url);
      finishRequest=logger?.metrics.llm();
      if (permit) logger?.emit('info','LLM_REQUEST_STARTED',{module:'llm',functionName:'send',stage:'TRANSPORT',outcome:'started',method:'POST',url});
      const text=await requestText(fetcher,'LLM connector',url,{method:'POST',body,
        headers:{authorization:permit ? server.LLM_API_KEY : 'Bearer '+server.LLM_API_KEY,'content-type':'application/json'}},timeout,{
        onResponse:value=>{status=value;},logResponseBody:false,maxResponseBytes:6*maximum+65536,oversizedCode:'LLM_RESPONSE_TOO_LARGE',
        sanitizeTransportError:err=>{
          tooLarge=err instanceof ServiceError && err.code==='LLM_RESPONSE_TOO_LARGE';
          const cause=err instanceof Error ? err.cause ?? err : undefined;
          const code=String((cause as NodeJS.ErrnoException|undefined)?.code ?? '');
          if (status!==undefined && (status<200 || status>=300)) reason='LLM_HTTP_ERROR';
          else if (err instanceof Error && /^(Timeout|Abort)Error$/.test(err.name) || /TIMEOUT|ETIMEDOUT/.test(code))
            reason='LLM_TIMEOUT';
          else if (/TLS|SSL|CERT|SELF_SIGNED|UNABLE_TO_VERIFY/.test(code)) reason='LLM_TLS_ERROR';
          else if (code==='ENOTFOUND' || code==='EAI_AGAIN') reason='LLM_DNS_ERROR';
          else if (code==='ECONNREFUSED') reason='LLM_CONNECTION_REFUSED';
          return failure('LLM_FAILED');
        },
      });
      validated=startTask('llm','validateResponse','LLM_RESPONSE_VALIDATION');
      reason='LLM_INVALID_ENVELOPE';
      const payload=parseStructured(text,false,4,16);
      if (payload && typeof payload==='object' && Object.hasOwn(payload,'error')) reason='LLM_CONNECTOR_ERROR';
      const envelope=response.parse(payload);
      if (Buffer.byteLength(envelope.response)>maximum) { tooLarge=true; throw failure(); }
      reason='LLM_INVALID_DIAGNOSTIC_JSON';
      const parsed=parseStructured(envelope.response,false,8,512);
      reason='LLM_RESPONSE_REJECTED';
      const legacy=answer.safeParse(parsed);
      let output:string;
      if (!permit && legacy.success) {
        const codes=legacy.data.recommendations;
        if (new Set(codes).size!==codes.length) throw failure();
        output=codes.map(code=>recommendations[code]).join('\n');
        if (guard.containsProtected(output)) throw failure();
      } else output=protectAnalysis(parsed,refs,guard);
      if (Buffer.byteLength(output)>maximum) { tooLarge=true; throw failure(); }
      validated('completed');
      finishRequest?.('completed');
      if (permit) logger?.emit('info','LLM_REQUEST_COMPLETED',{module:'llm',functionName:'validateResponse',outcome:'completed',
        status,durationMs:performance.now()-started});
      return output;
    } catch (error) {
      finishRequest?.('failed');
      const rejected=!tooLarge && reason==='LLM_RESPONSE_REJECTED';
      validated?.(rejected?'blocked':'failed',tooLarge?'LLM_RESPONSE_TOO_LARGE':reason);
      if (rejected) logger?.metrics.blockLlm();
      if (tooLarge) logger?.emit('warn','LLM_RESPONSE_LIMIT',{errorCode:'LLM_RESPONSE_TOO_LARGE',limitBytes:maximum});
      const pendingRelease=error instanceof ServiceError && error.code==='LLM_RELEASE_PENDING';
      if (pendingRelease) throw error;
      if (permit) logger?.emit('warn','LLM_REQUEST_FAILED',{module:'llm',status,outcome:'failed',
        stage:validated?'LLM_RESPONSE_VALIDATION':'TRANSPORT',
        durationMs:performance.now()-started,errorCode:tooLarge?'LLM_RESPONSE_TOO_LARGE':reason});
      throw failure(tooLarge?'LLM_RESPONSE_TOO_LARGE':'LLM_FAILED');
    }
    finally { guard.clear(); refs.clear(); }
  }
  function discard(handle:InternalAnalysisResult|ApprovedRequest) {
    const state=sessions.get(handle as InternalAnalysisResult);
    if (state) state.tokens.length=0;
    sessions.delete(handle as InternalAnalysisResult);
    const pending=requests.get(handle as ApprovedRequest);
    pending?.guard.clear();
    pending?.refs.clear();
    requests.delete(handle as ApprovedRequest);
  }
  return Object.freeze({analyze,inspect,prepare,send,discard});
}
