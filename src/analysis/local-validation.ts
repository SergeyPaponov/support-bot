import { Budget, headers } from '../sanitization/formats.js';
import { parseApiReference } from '../api-identity.js';
import { parseStructured } from '../sanitization/structured-json.js';
import { record, validateRequest } from '../sanitization/validation.js';
import type { Policy } from '../sanitization/policy.js';
import { verifySnapshot, type InternalSnapshot } from './internal-context.js';
import type { AnalysisPlan } from './contracts.js';

export const checks = ['required','type','minLength','maxLength','minimum','maximum','pattern','enum','OTHER'] as const;
export const states = ['PASSED','FAILED','NOT_EVALUATED','INSUFFICIENT_INFORMATION'] as const;
export type Validation = {
  status:typeof states[number];
  limitation?:'SPEC_MISSING'|'IDENTITY_UNRESOLVED'|'OPERATION_UNRESOLVED'|'BODY_UNAVAILABLE'|'UNSUPPORTED_SPEC';
  findings:{constraint:typeof checks[number]; result:'pass'|'fail'|'not_evaluated'}[];
  structure?:{version:'SWAGGER_2'|'OPENAPI_3';type:'object'|'array';typePath:string; properties:Record<string,unknown>; required:string[]};
};
function missing(limitation:Validation['limitation']):Validation {
  return {status:'INSUFFICIENT_INFORMATION',limitation,findings:[]};
}

// Reuse the bounded APIC decoder. Content-Type is a singleton even when the
// container permits repeated headers. A second source must agree with the first.
function requestMedia(doc:Record<string,unknown>,limits:Policy['limits']) {
  try {
    const values:unknown[]=[];
    if (doc.request_content_type!==undefined) values.push(doc.request_content_type);
    if (doc.request_http_headers!==undefined) {
      const budget=new Budget({version:1,defaultAction:'exclude',freeText:'exclude',rules:[],limits});
      let input:unknown=doc.request_http_headers;
      if (typeof input==='string') {
        budget.text(input);
        if (/^\s*[[{]/.test(input)) input=parseStructured(input,false,limits.maxDepth,limits.maxNodes);
      }
      const field=headers(input,budget)['content-type'];
      if (field!==undefined) values.push(field);
    }
    const params=new Map<string,string>();
    for (const value of values) {
      if (typeof value!=='string' || value.length>limits.maxFieldChars || /[\x00-\x1f\x7f,]/.test(value)) return;
      const [media,...parts]=value.split(';');
      if (media?.trim().toLowerCase()!=='application/json') return;
      const seen=new Set<string>();
      for (const part of parts) {
        const m=/^([\w.-]+)\s*=\s*(?:"([\w.+-]+)"|([\w.+-]+))$/.exec(part.trim());
        if (!m) return;
        const key=m[1]!.toLowerCase();
        const token=m[2] ?? m[3]!;
        const v=key==='charset'?token.toLowerCase():token;
        if (seen.has(key) || (params.has(key) && params.get(key)!==v)) return;
        seen.add(key);
        params.set(key,v);
      }
    }
    if (values.length) return 'application/json';
  } catch { return; }
}

// A single, explicitly identified public APIC request is required. Never pair across events.
export async function localValidation(s:InternalSnapshot, plan:AnalysisPlan, text:string|undefined,
  limits:Policy['limits']):Promise<Validation> {
  verifySnapshot(s);
  if (plan.swagger==='NOT_REQUIRED') return {status:'NOT_EVALUATED',findings:[]};
  if (text===undefined) return missing('SPEC_MISSING');
  const apic=s.context.apicTransactions;
  if (plan.apiIdentity!=='OBSERVED' || apic.length!==1) return missing('IDENTITY_UNRESOLVED');
  const {eventId,metadata:m}=apic[0]!;
  if (!m || s.limited(eventId) || s.evidence.parsed(eventId).length!==1 ||
      s.context.normalizationWarnings.some(w=>w.eventId===eventId && w.code==='OPAQUE_RAW')) return missing('BODY_UNAVAILABLE');
  const doc=s.evidence.parsed(eventId)[0]!;
  if (record(doc.event)) return missing('OPERATION_UNRESOLVED');
  if (typeof text!=='string' || Buffer.byteLength(text)>128000) return missing('UNSUPPORTED_SPEC');
  let spec:unknown;
  try { spec=parseStructured(text,false,limits.maxDepth,limits.maxNodes); }
  catch { return missing('UNSUPPORTED_SPEC'); }
  if (!record(spec) || !record(spec.info) || !record(spec.paths)) return missing('UNSUPPORTED_SPEC');
  const ref=parseApiReference(m.api_ref);
  const name=m.api_name ?? ref?.name, version=m.api_version ?? ref?.version;
  if ((m.api_ref && !ref) || typeof name!=='string' || typeof version!=='string' ||
      name!==spec.info['x-ibm-name'] || version!==spec.info.version) return missing('IDENTITY_UNRESOLVED');
  const path=doc.operation_path;
  const methods=[m.request_method,m.http_method,doc.method].filter(v=>v!==undefined);
  const method=methods[0];
  if (typeof method!=='string' || !/^(post|put|patch|delete)$/i.test(method) ||
      methods.some(v=>typeof v!=='string'||v.toLowerCase()!==method.toLowerCase()) ||
      typeof path!=='string' || !path.startsWith('/') || path.length>256 || !Object.hasOwn(spec.paths,path) ||
      !requestMedia(doc,limits)) return missing('OPERATION_UNRESOLVED');
  const verb=method.toLowerCase(), item=spec.paths[path];
  if (!record(item) || '$ref' in item || !record(item[verb])) return missing('OPERATION_UNRESOLVED');
  const op=item[verb];
  const media='application/json';
  const base='/spec/paths/'+path.replaceAll('~','~0').replaceAll('/','~1')+'/'+verb;
  let schema:unknown, typePath:string;
  if (spec.swagger==='2.0' && !('openapi' in spec)) {
    const consumes=op.consumes ?? spec.consumes;
    if (!Array.isArray(consumes) || !consumes.includes(media) || !Array.isArray(op.parameters) ||
        op.parameters.some(p=>!record(p)||'$ref' in p) || item.parameters!==undefined) return missing('OPERATION_UNRESOLVED');
    const bodies=op.parameters.filter(p=>p.in==='body');
    if (bodies.length!==1) return missing('OPERATION_UNRESOLVED');
    schema=bodies[0].schema;
    typePath=base+'/parameters/'+op.parameters.indexOf(bodies[0])+'/schema/type';
  } else if (typeof spec.openapi==='string' && /^3\.[01]\.\d+$/.test(spec.openapi) && !('swagger' in spec)) {
    const rb=op.requestBody;
    if (!record(rb) || '$ref' in rb || !record(rb.content) || !record(rb.content[media])) return missing('OPERATION_UNRESOLVED');
    schema=rb.content[media].schema;
    typePath=base+'/requestBody/content/application~1json/schema/type';
  } else return missing('UNSUPPORTED_SPEC');
  if (!record(schema)) return missing('UNSUPPORTED_SPEC');
  const body=doc.request_body;
  if (body===undefined || body==='') return missing('BODY_UNAVAILABLE');
  if (typeof body==='string') {
    if (body.length>limits.maxFieldChars) return missing('BODY_UNAVAILABLE');
    try { parseStructured(body,false,limits.maxDepth,limits.maxNodes); }
    catch { return missing('BODY_UNAVAILABLE'); }
  }
  // Local traversal has no disclosure rules. The callback never records the observed value.
  const local:Policy={version:1,defaultAction:'exclude',freeText:'exclude',limits,
    rules:[{path:'/local/request_body/**',action:'shape_and_validate'}]};
  let skipped=false;
  const rows=await validateRequest(spec,{request_body:body,request_method:method,operation_path:path,
    request_content_type:media},'/local',eventId,local,()=>({}),()=>false,()=>{skipped=true;});
  const findings=rows.map(f=>({constraint:checks.find(k=>k===f.constraint) ?? 'OTHER' as const,result:f.result}));
  if (skipped && findings.length<limits.maxFindings) findings.push({constraint:'OTHER',result:'not_evaluated'});
  const status=findings.some(f=>f.result==='fail') ? 'FAILED' :
    skipped || !findings.length || findings.some(f=>f.result==='not_evaluated') ? 'NOT_EVALUATED' : 'PASSED';
  const validation:Validation={status,findings};
  if (schema.type==='object' || schema.type==='array')
    validation.structure={version:spec.swagger==='2.0'?'SWAGGER_2':'OPENAPI_3',type:schema.type,typePath,
      properties:record(schema.properties)?schema.properties:{},
      required:Array.isArray(schema.required)?schema.required.filter((v):v is string=>typeof v==='string'):[]};
  return validation;
}

// Synthetic comparison only within one confirmed APIC envelope, with two unambiguous JSON bodies.
export function accountMismatch(s:InternalSnapshot) {
  verifySnapshot(s);
  if (s.context.apicTransactions.length!==1) return false;
  const {eventId}=s.context.apicTransactions[0]!;
  if (s.limited(eventId) || s.evidence.parsed(eventId).length!==1 ||
      s.context.normalizationWarnings.some(w=>w.eventId===eventId && w.code==='OPAQUE_RAW')) return false;
  const facts=s.view.evidence.find(e=>e.eventId===eventId)?.facts ?? [];
  function identifier(path:string) {
    const matches=facts.filter(f=>f.path===path && f.format==='json' && !f.templateId);
    const v=matches[0]?.value;
    return matches.length===1 && typeof v==='string' && /^[A-Za-z0-9_-]{1,128}$/.test(v) ? v : undefined;
  }
  const a=identifier('/raw/request_body/accountId'), b=identifier('/raw/backend_request_body/accountId');
  return !!a && !!b && a!==b;
}
