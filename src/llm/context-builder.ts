import { z } from 'zod';
import { categories, type AnalysisResult } from '../analysis/contracts.js';
import { checks, states, type Validation } from '../analysis/local-validation.js';
import type { InternalView } from '../analysis/internal-context.js';
import { ruleFor, type Policy } from '../sanitization/policy.js';
import type { SanitizedTransactionContext } from '../sanitization/safe-transaction.js';

export const permissions = z.strictObject({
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
    id,source:z.enum(['APIC','ACE','UNKNOWN']),
    step:z.enum(['APIC_TRANSACTION','ACE_HTTP_REQUEST','ACE_REQUEST','PROVIDER_REQUEST','PROVIDER_RESPONSE','ACE_RESPONSE','UNKNOWN']),
    status:z.number().int().min(100).max(599).optional(),
    certainty:z.enum(['CONFIRMED','UNKNOWN','AMBIGUOUS','CANDIDATE']),
  })).max(1000),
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
  scope:z.literal('REQUEST_ROOT_ONLY'),
})]);
export type Documents = [z.infer<typeof dataSchema>,z.infer<typeof specSchema>];

export function buildOutbound(safe:SanitizedTransactionContext, internal:InternalView, result:AnalysisResult,
  validation:Validation,mismatch:boolean,policy:Policy,allow:z.infer<typeof permissions>):Documents {
  const incomplete=safe.sanitizationReport.detailsWithheld;
  const data:z.infer<typeof dataSchema>={
    transaction:safe.transactionRef,discovery:safe.sanitizationReport.discovery,
    timeline:safe.timeline.map(e=>({id:e.eventId,source:e.source,step:e.eventType,
      status:e.certainty==='CONFIRMED'?e.httpStatus:undefined,certainty:e.certainty})),
    evidence:[],conclusions:[],findings:[],limitations:[],
  };
  const limits=new Set<typeof data.limitations[number]>();
  if (incomplete) limits.add('DETAILS_WITHHELD');
  if (internal.partial) limits.add('LOCAL_DETAILS_INCOMPLETE');
  if (result.limitations.length) limits.add('PARTIAL_CHAIN');
  const original=new Map(internal.evidence.map(e=>[e.eventId,e.facts]));
  const released=new Map(safe.evidence.map(e=>[e.eventId,e.facts]));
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
    // Even authorized values stay local. Send only the attested kind and link to the timeline.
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
  const s=validation.structure;
  const permitted=(path:string)=>{
    const rule=ruleFor(policy,path);
    return rule?.action==='allow' && !rule.values;
  };
  if (!incomplete && allow.structure && s && permitted(s.typePath) &&
      permitted(s.version==='OPENAPI_3'?'/spec/openapi':'/spec/swagger')) {
    spec={available:true,version:s.version,type:s.type,scope:'REQUEST_ROOT_ONLY'};
  } else if (result.analysisPlan.swagger!=='NOT_REQUIRED') {
    limits.add(result.analysisPlan.swagger==='REQUIRED'?'REQUIRED_SPEC_WITHHELD':'SPEC_WITHHELD');
  }
  data.limitations=[...limits];
  return [dataSchema.parse(data),specSchema.parse(spec)];
}
