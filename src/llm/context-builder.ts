import { z } from 'zod';
import { categories, type AnalysisResult } from '../analysis/contracts.js';
import { checks, states, type Validation } from '../analysis/local-validation.js';
import type { InternalView } from '../analysis/internal-context.js';
import { record } from '../sanitization/validation.js';
import { mandatoryKey, ruleFor, type Policy } from '../sanitization/policy.js';
import type { SanitizedTransactionContext } from '../sanitization/safe-transaction.js';

const field=z.string().regex(/^[A-Za-z][A-Za-z0-9_.-]{0,63}$/).refine(k=>!mandatoryKey(k));
const detailKind=z.enum(['CODE','MESSAGE','SERVICE']);
const constraint=z.strictObject({
  field,type:z.enum(['object','array','string','number','integer','boolean']).optional(),
  required:z.boolean().optional(),minLength:z.number().int().nonnegative().optional(),
  maxLength:z.number().int().nonnegative().optional(),minimum:z.number().finite().optional(),maximum:z.number().finite().optional(),
});
export const permissions = z.strictObject({
  details:z.array(z.strictObject({path:z.string().max(256).regex(/^\/(raw|metadata)\//),kind:detailKind})).max(32).default([]),
  latency:z.boolean().default(false),constraintFields:z.array(field).max(32).default([]),
  categories:z.array(z.enum(categories).exclude(['UNKNOWN'])).max(categories.length).default([]),
  mismatch:z.boolean().default(false), validation:z.boolean().default(false), structure:z.boolean().default(false),
});
const id=z.string().regex(/^splunk:[1-9]\d{0,3}$/);
const ref=z.string().regex(/^proof:[1-9]\d{0,3}$/);
const confidence=z.enum(['HIGH','MEDIUM','LOW']);
export const dataSchema=z.strictObject({
  transaction:z.literal('transaction:1'),
  discovery:z.enum(['COMPLETE','INCOMPLETE']),
  timeline:z.array(z.strictObject({
    id,durationMs:z.number().min(0).max(86400000).optional(),source:z.enum(['APIC','ACE','UNKNOWN']),
    step:z.enum(['APIC_TRANSACTION','ACE_HTTP_REQUEST','ACE_REQUEST','PROVIDER_REQUEST','PROVIDER_RESPONSE','ACE_RESPONSE','UNKNOWN']),
    status:z.number().int().min(100).max(599).optional(),
    certainty:z.enum(['CONFIRMED','UNKNOWN','AMBIGUOUS','CANDIDATE']),
  })).max(1000),
  details:z.array(z.strictObject({event:id,kind:detailKind,value:z.union([z.string().min(1).max(512),z.number().int().safe()])})).max(500).optional(),
  evidence:z.array(z.strictObject({ref,event:id,kind:z.enum(['CODE','TEMPLATE'])})).max(1000),
  conclusions:z.array(z.strictObject({
    ref,category:z.enum(categories).exclude(['UNKNOWN']),confidence,
    hypothesis:z.enum(['CLIENT','APIC','ACE','BACKEND','ACE_OR_BACKEND','UNKNOWN']),hypothesisConfidence:confidence,
  })).max(1000),
  findings:z.array(z.strictObject({findingCode:z.literal('ACCOUNT_IDENTIFIER_MISMATCH'),result:z.literal('OBSERVED')})).max(1),
  validation:z.strictObject({status:z.enum(states),checks:z.array(z.strictObject({
    constraint:z.enum(checks),result:z.enum(['pass','fail','not_evaluated']),
  })).max(500)}).optional(),
  limitations:z.array(z.enum(['DETAILS_WITHHELD','CONCLUSION_WITHHELD','FINDINGS_WITHHELD','SPEC_WITHHELD',
    'REQUIRED_SPEC_WITHHELD','VALIDATION_INCOMPLETE','PARTIAL_CHAIN','LOCAL_DETAILS_INCOMPLETE'])).max(8),
});
export const specSchema=z.union([z.strictObject({available:z.literal(false)}), z.strictObject({
  available:z.literal(true),version:z.enum(['SWAGGER_2','OPENAPI_3']),type:z.enum(['object','array']),
  scope:z.enum(['REQUEST_ROOT_ONLY','SELECTED_CONSTRAINTS']),constraints:z.array(constraint).min(1).max(32).optional(),
})]);
export type Documents = [z.infer<typeof dataSchema>,z.infer<typeof specSchema>];

type Contract={context:Record<string,unknown>;typePath:string};
function requestStructure({context,typePath}:Contract):Validation['structure'] {
  let schema:unknown=context;
  for (const segment of typePath.split('/').slice(2,-1)) {
    const key=segment.replaceAll('~1','/').replaceAll('~0','~');
    if (Array.isArray(schema)) schema=schema[Number(key)];
    else if (record(schema) && Object.hasOwn(schema,key)) schema=schema[key];
    else return;
  }
  if (!record(schema) || (schema.type!=='object' && schema.type!=='array')) return;
  return {version:context.swagger==='2.0'?'SWAGGER_2':'OPENAPI_3',type:schema.type,typePath,
    properties:record(schema.properties)?schema.properties:{},
    required:Array.isArray(schema.required)?schema.required.filter((v):v is string=>typeof v==='string'):[]};
}

export function buildOutbound(safe:SanitizedTransactionContext, internal:InternalView, result:AnalysisResult,
  validation:Pick<Validation,'status'|'findings'>,contract:Contract|undefined,
  mismatch:boolean,policy:Policy,allow:z.infer<typeof permissions>):Documents {
  const incomplete=safe.sanitizationReport.detailsWithheld;
  const data:z.infer<typeof dataSchema>={
    transaction:safe.transactionRef,discovery:safe.sanitizationReport.discovery,
    timeline:safe.timeline.map(e=>({id:e.eventId,
      durationMs:allow.latency && !incomplete && e.source!=='UNKNOWN' ?
        e.latency.find(l=>l.field==='duration_ms' && l.interpretation==='NORMALIZED')?.durationMs:undefined,
      source:e.source,step:e.eventType,
      status:e.certainty==='CONFIRMED'?e.httpStatus:undefined,certainty:e.certainty})),
    evidence:[],conclusions:[],findings:[],limitations:[],
  };
  const limits=new Set<typeof data.limitations[number]>();
  if (incomplete) limits.add('DETAILS_WITHHELD');
  if (internal.partial) limits.add('LOCAL_DETAILS_INCOMPLETE');
  if (result.limitations.length) limits.add('PARTIAL_CHAIN');
  const original=new Map(internal.evidence.map(e=>[e.eventId,e.facts]));
  const released=new Map(safe.evidence.map(e=>[e.eventId,e.facts]));
  if (!incomplete && allow.details.length) {
    const selectors=new Map(allow.details.map(d=>[d.path,d.kind]));
    if (selectors.size!==allow.details.length) throw new TypeError();
    for (const {eventId,facts} of safe.evidence) for (const fact of facts) {
      const kind=selectors.get(fact.path);
      if (!kind) continue;
      const rule=policy.transactionRules?.find(r=>r.path===fact.path);
      // Release only literal allowlisted scalars and sanitized templates, never containers.
      if (rule?.action!=='allow' && !(kind==='MESSAGE' && rule?.action==='sanitize_template')) continue;
      const value=fact.value;
      const validText=typeof value==='string' && (kind==='MESSAGE'
        ? value.length>0 && !/[{}<>\r\n\0]/.test(value)
        : /^[A-Za-z0-9_.:-]{1,128}$/.test(value));
      if (validText || (kind==='CODE' && typeof value==='number')) {
        (data.details ??= []).push({event:eventId,kind,value});
      }
    }
  }
  for (const d of result.diagnoses) {
    if (d.category==='UNKNOWN' || d.factIndex===undefined) continue;
    const f=original.get(d.eventId)?.[d.factIndex];
    if (!f) throw new Error();
    // Match by event, origin and positions, never by index into a differently filtered array.
    const matches=released.get(d.eventId)?.filter(v=>v.path===f.path && v.format===f.format &&
      JSON.stringify(v.positions)===JSON.stringify(f.positions) && JSON.stringify(v.trail)===JSON.stringify(f.trail) &&
      (f.templateId ? v.templateId===f.templateId && f.value===v.value : !v.templateId && v.value===f.value));
    if (incomplete || !allow.categories.includes(d.category) || matches?.length!==1) {
      limits.add('CONCLUSION_WITHHELD'); continue;
    }
    // The separate details permission controls any accompanying value.
    const ref='proof:'+(data.evidence.length+1);
    data.evidence.push({ref,event:d.eventId,kind:f.templateId?'TEMPLATE':'CODE'});
    data.conclusions.push({ref,category:d.category,confidence:d.categoryConfidence,
      hypothesis:d.suspectedOrigin,hypothesisConfidence:d.rootCauseConfidence});
  }
  if (!incomplete && allow.mismatch && mismatch)
    data.findings.push({findingCode:'ACCOUNT_IDENTIFIER_MISMATCH',result:'OBSERVED'});
  if (!incomplete && allow.validation) {
    data.validation={status:validation.status,checks:validation.findings.map(f=>({constraint:f.constraint,result:f.result}))};
    if (validation.status==='INSUFFICIENT_INFORMATION' || validation.status==='NOT_EVALUATED') limits.add('VALIDATION_INCOMPLETE');
  }
  if (incomplete || !allow.mismatch || !allow.validation) limits.add('FINDINGS_WITHHELD');
  let spec:Documents[1]={available:false};
  const s=contract && requestStructure(contract);
  const permitted=(path:string)=>{
    const rule=ruleFor(policy,path);
    return rule?.action==='allow' && !rule.values;
  };
  if (!incomplete && allow.structure && s && permitted(s.typePath) &&
      permitted(s.version==='OPENAPI_3'?'/spec/openapi':'/spec/swagger')) {
    const root=s.typePath.slice(0,-5);
    const constraints:z.infer<typeof constraint>[]=[];
    for (const name of new Set(allow.constraintFields)) {
      const property=s.properties[name];
      if (!Object.hasOwn(s.properties,name) || !record(property) || '$ref' in property) continue;
      const item:z.infer<typeof constraint>={field:name};
      for (const k of ['type','minimum','maximum','minLength','maxLength'] as const) {
        if (!permitted(root+'/properties/'+name+'/'+k) || property[k]===undefined) continue;
        const parsed=constraint.safeParse({field:name,[k]:property[k]});
        if (parsed.success) Object.assign(item,parsed.data);
      }
      if (permitted(root+'/required') && s.required.includes(name)) item.required=true;
      if (Object.keys(item).length>1) constraints.push(item);
    }
    spec=constraints.length ? {available:true,version:s.version,type:s.type,scope:'SELECTED_CONSTRAINTS',constraints} :
      {available:true,version:s.version,type:s.type,scope:'REQUEST_ROOT_ONLY'};
  } else if (result.analysisPlan.swagger!=='NOT_REQUIRED') {
    limits.add(result.analysisPlan.swagger==='REQUIRED'?'REQUIRED_SPEC_WITHHELD':'SPEC_WITHHELD');
  }
  data.limitations=[...limits];
  return [dataSchema.parse(data),specSchema.parse(spec)];
}
