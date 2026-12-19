import { z } from 'zod';
import { configuredSecrets, type Config } from '../config.js';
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
import { serializeRequest,checkWire } from './outbound-security-gate.js';

type Server = Pick<Config,'LLM_URL'|'LLM_API_KEY'|'LLM_MAX_RESPONSE_BYTES'|'UPSTREAM_TIMEOUT_MS'|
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
const response=z.strictObject({success:z.literal(true),response:z.string().min(1)});

type Summary={analysis:AnalysisResult;validation:Pick<Validation,'status'|'limitation'|'findings'>;
  findings:readonly {findingCode:'ACCOUNT_IDENTIFIER_MISMATCH';result:'OBSERVED'}[]};
type State={snapshot:InternalSnapshot;summary:Summary;validation:Validation;tokens:string[]};
declare const internal:unique symbol, approved:unique symbol;
export type InternalAnalysisResult={readonly [internal]:true};
export type ApprovedRequest={readonly [approved]:true};
const ticket=<T>()=>Object.freeze(Object.create(null)) as T;
const failure=(code='OUTBOUND_BLOCKED')=>new ServiceError(code,'Private analysis unavailable');
function endpoint(c:Server) {
  const text=c.LLM_URL.replace(/\{(org|catalog|connector_id)\}/g,(_,key:string)=>{
    const v=key==='org'?c.LLM_ORG:key==='catalog'?c.LLM_CATALOG:c.LLM_CONNECTOR_ID;
    if (!v || !/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,199}$/.test(v)) throw failure();
    return v;
  });
  const url=new URL(text);
  if (!/^https:\/\/[^/?#@\\\s{}]+(?:\/[^?#{}\\\s]*)?$/.test(text) || url.username || url.password ||
      !/^[\x21-\x7e]+$/.test(c.LLM_API_KEY) || configuredSecrets(c).some(s=>text.includes(s) ||
        decodeURIComponent(text).includes(s) || text.includes(Buffer.from(s).toString('base64url')))) throw failure();
  return url.href;
}

// Only trusted bootstrap code supplies settings and transport. No per-request overrides.
export function createPrivateAnalysis(options:Options,fetcher:Fetch) {
  const server=Object.freeze({...options.server});
  const url=endpoint(server);
  const timeout=z.number().int().min(100).max(120000).parse(server.UPSTREAM_TIMEOUT_MS);
  const maximum=z.number().int().min(1).max(2097152).parse(server.LLM_MAX_RESPONSE_BYTES);
  const policy=immutable(validatePolicy(options.policy));
  const mapping=Object.freeze({...options.mapping});
  const allow=permissions.parse(options.disclosure ?? {});
  const json=options.diagnosticsJson ?? '{}';
  if (typeof json!=='string' || Buffer.byteLength(json)>128000) throw failure();
  const diagnostics=diagnosticOptions.parse(parseStructured(json,false,12,12000));
  const sessions=new WeakMap<InternalAnalysisResult,State>();
  const requests=new WeakMap<ApprovedRequest,string>();

  async function analyze(text:string,id:string,spec?:string):Promise<InternalAnalysisResult> {
    try {
      const snapshot=normalizeInternal(text,id,mapping,policy.limits,diagnostics.templates);
      const analysis=analyzeTransaction(snapshot.view,diagnostics.rules);
      const validation=await localValidation(snapshot,analysis.analysisPlan,spec,policy.limits);
      const summary=immutable<Summary>({analysis,validation:{status:validation.status,
        limitation:validation.limitation,findings:validation.findings},
        findings:accountMismatch(snapshot)?[{findingCode:'ACCOUNT_IDENTIFIER_MISMATCH',result:'OBSERVED'}]:[]});
      const handle=ticket<InternalAnalysisResult>();
      sessions.set(handle,{snapshot,summary,validation,tokens:currentApicTokens()});
      return handle;
    } catch { throw failure('INTERNAL_ANALYSIS_BLOCKED'); }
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
    try {
      if (!state) throw failure();
      const {snapshot,summary,validation,tokens}=state;
      const body=withDisclosure({policy,config:server,tokens,context:snapshot.context,evidence:snapshot.evidence},
        (safe,scan)=>{
          const docs=buildOutbound(safe,snapshot.view,summary.analysis,validation,!!summary.findings.length,policy,allow);
          // The response can only select from these fixed, pre-screened sentences.
          scan(JSON.stringify(recommendations));
          return checkWire(serializeRequest(docs),docs,scan);
        });
      const request=ticket<ApprovedRequest>();
      logger?.emit('info','LLM_GATE_DECISION',{module:'llm',functionName:'prepare',status:'APPROVED',
        eventCount:snapshot.view.timeline.length,durationMs:performance.now()-started});
      requests.set(request,body);
      return request;
    } catch {
      logger?.emit('warn','LLM_GATE_DECISION',{module:'llm',functionName:'prepare',status:'BLOCKED',
        errorCode:'OUTBOUND_BLOCKED',durationMs:performance.now()-started});
      throw failure();
    } finally { if (state) state.tokens.length=0; }
  }

  async function send(request:ApprovedRequest) {
    const body=requests.get(request);
    requests.delete(request);
    if (!body) throw failure();
    let tooLarge=false;
    try {
      const text=await requestText(fetcher,'LLM connector',url,{method:'POST',body,
        headers:{authorization:'Bearer '+server.LLM_API_KEY,'content-type':'application/json'}},timeout,{
        logResponseBody:false,maxResponseBytes:6*maximum+65536,oversizedCode:'LLM_RESPONSE_TOO_LARGE',
        sanitizeTransportError:err=>{
          tooLarge=err instanceof ServiceError && err.code==='LLM_RESPONSE_TOO_LARGE';
          return failure('LLM_FAILED');
        },
      });
      const envelope=response.parse(parseStructured(text,false,4,16));
      if (Buffer.byteLength(envelope.response)>maximum) { tooLarge=true; throw failure(); }
      const codes=answer.parse(parseStructured(envelope.response,false,4,16)).recommendations;
      if (new Set(codes).size!==codes.length) throw failure();
      const output=codes.map(code=>recommendations[code]).join('\n');
      if (Buffer.byteLength(output)>maximum) { tooLarge=true; throw failure(); }
      return output;
    } catch { throw failure(tooLarge?'LLM_RESPONSE_TOO_LARGE':'LLM_FAILED'); }
  }
  function discard(handle:InternalAnalysisResult|ApprovedRequest) {
    const state=sessions.get(handle as InternalAnalysisResult);
    if (state) state.tokens.length=0;
    sessions.delete(handle as InternalAnalysisResult);
    requests.delete(handle as ApprovedRequest);
  }
  return Object.freeze({analyze,inspect,prepare,send,discard});
}
