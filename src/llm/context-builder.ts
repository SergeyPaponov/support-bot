import { type contractSources,resolveContractObject } from './swagger-context.js';
import { z } from 'zod';
import { categories, type AnalysisResult } from '../analysis/contracts.js';
import { checks, states, type Validation } from '../analysis/local-validation.js';
import type { InternalView } from '../analysis/internal-context.js';
import { record } from '../sanitization/validation.js';
import { mandatoryKey, ruleFor, type Policy } from '../sanitization/policy.js';
import type { SanitizedTransactionContext } from '../sanitization/safe-transaction.js';

const field=z.string().regex(/^[A-Za-z][A-Za-z0-9_.-]{0,63}$/).refine(k=>!mandatoryKey(k));
const detailKind=z.enum(['CODE','MESSAGE','SERVICE']);
const count=z.number().int().nonnegative();
const scalar=z.strictObject({
  type:z.enum(['object','array','string','number','integer','boolean','null']).optional(),
  format:z.enum(['int32','int64','float','double','date','date-time','uuid','email','uri','ipv4','ipv6','byte','binary']).optional(),
  minLength:count.optional(),maxLength:count.optional(),minimum:z.number().finite().optional(),maximum:z.number().finite().optional(),
  exclusiveMinimum:z.union([z.boolean(),z.number().finite()]).optional(),
  exclusiveMaximum:z.union([z.boolean(),z.number().finite()]).optional(),multipleOf:z.number().positive().optional(),
  minItems:count.optional(),maxItems:count.optional(),uniqueItems:z.boolean().optional(),
  minProperties:count.optional(),maxProperties:count.optional(),nullable:z.boolean().optional(),
  additionalProperties:z.boolean().optional(),
});
const branch=scalar.refine(v=>Object.keys(v).length>0);
const branches=z.array(branch).min(1).max(8);
const constraint=scalar.extend({
  field,parents:z.array(field).min(1).max(4).optional(),required:z.boolean().optional(),items:branch.optional(),
  allOf:branches.optional(),anyOf:branches.optional(),oneOf:branches.optional(),not:branch.optional(),
});
const mediaType=z.enum(['application/json','application/xml','text/xml','text/plain','application/problem+json',
  'application/problem+xml','application/octet-stream','application/x-www-form-urlencoded','multipart/form-data']);
const mediaList=z.array(mediaType).min(1).max(16);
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
  requestMediaTypes:mediaList.optional(),responseMediaTypes:mediaList.optional(),
  scope:z.enum(['REQUEST_ROOT_ONLY','SELECTED_CONSTRAINTS']),constraints:z.array(constraint).min(1).max(32).optional(),
})]);
export type Documents = [z.infer<typeof dataSchema>,z.infer<typeof specSchema>];

type Contract=NonNullable<ReturnType<typeof contractSources>>;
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

// Keep disclosure decisions at original JSON pointers. A partially projected
// alternative could invert the meaning of oneOf/not, so require whole branches.
function projectConstraints(contract:Contract,s:NonNullable<Validation['structure']>,fields:string[],
  permitted:(path:string)=>boolean) {
  const constraints:z.infer<typeof constraint>[]=[];
  const names=new Set(fields);
  const legacy=s.version==='SWAGGER_2';
  const v31=String(contract.context.openapi).startsWith('3.1.');
  let remaining=128;
  function terms(value:Record<string,unknown>,path:string,whole=false) {
    const result:Record<string,unknown>={};
    for (const [key,v] of Object.entries(value)) {
      if (!Object.hasOwn(scalar.shape,key)||!permitted(path+'/'+key)||
          (key==='nullable'&&(legacy||v31))||(v==='null'&&!v31)||
          (key.startsWith('exclusive') && (typeof v==='boolean')===v31)||
          (key==='additionalProperties' && ('properties' in value||'patternProperties' in value))||
          !scalar.safeParse({[key]:v}).success) {
        if (whole) return;
        continue;
      }
      result[key]=v;
    }
    // Swagger and OAS 3.0 exclusive bounds are modifiers of the same limit.
    if (!v31) for (const k of ['minimum','maximum']) {
      const modifier=k==='minimum'?'exclusiveMinimum':'exclusiveMaximum';
      if (value[modifier]===true && !(modifier in result)) delete result[k];
      if (!(k in result)) delete result[modifier];
    }
    if (whole && Object.keys(result).length!==Object.keys(value).length) return;
    return Object.keys(result).length?result:undefined;
  }
  function visit(properties:Record<string,unknown>,required:unknown,path:string,parents:string[]) {
    for (const name of names) {
      if (remaining<=0 || constraints.length>=32) return;
      if (!Object.hasOwn(properties,name)||!record(properties[name])) continue;
      remaining--;
      const origin=path+'/properties/'+name;
      const resolved=resolveContractObject(contract.context,properties[name],origin,legacy?'definitions':'schemas');
      const {value:p,path:at}=resolved;
      if (at!==origin && !permitted(origin+'/$ref')) continue;
      const item:Record<string,unknown>={...terms(p,at)};
      if (Array.isArray(required)&&required.includes(name)&&permitted(path+'/required')) item.required=true;
      for (const k of ['not','items','allOf','oneOf','anyOf']) {
        const group=p[k],base=at+'/'+k;
        if (!group||!permitted(base)) continue;
        if (k==='not'||k==='items') {
          const branch=record(group)&&terms(group,base,true);
          if (branch) item[k]=branch;
        } else if (Array.isArray(group)&&group.length && group.length<=8) {
          const values=group.map((v,i)=>record(v)&&terms(v,base+'/'+i,true));
          if (values.every(Boolean)) item[k]=values;
        }
      }
      if (Object.keys(item).length) constraints.push(constraint.parse({field:name,...(parents.length?{parents}:{}),...item}));
      if (parents.length<4 && record(p.properties) && permitted(at+'/properties'))
        visit(p.properties,p.required,at,[...parents,name]);
    }
  }
  visit(s.properties,s.required,s.typePath.slice(0,-5),[]);
  return constraints;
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
  if (!incomplete && allow.structure && contract && s && permitted(s.typePath) &&
      permitted(s.version==='OPENAPI_3'?'/spec/openapi':'/spec/swagger')) {
    const media=(entries:Contract['request'])=>{
      const values=new Set<z.infer<typeof mediaType>>();
      for (const {value,path} of entries) {
        const parsed=mediaType.safeParse(value);
        if (!parsed.success) continue;
        const rule=ruleFor(policy,path);
        if (rule?.action==='allow' && (!rule.values || rule.values.includes(parsed.data))) values.add(parsed.data);
      }
      return values.size?[...values]:undefined;
    };
    try {
      const constraints=projectConstraints(contract,s,allow.constraintFields,permitted);
      spec={available:true,version:s.version,type:s.type,requestMediaTypes:media(contract.request),
        responseMediaTypes:media(contract.response),scope:constraints.length?'SELECTED_CONSTRAINTS':'REQUEST_ROOT_ONLY',
        ...(constraints.length?{constraints}:{})};
    } catch {
      limits.add(result.analysisPlan.swagger==='REQUIRED'?'REQUIRED_SPEC_WITHHELD':'SPEC_WITHHELD');
    }
  } else if (result.analysisPlan.swagger!=='NOT_REQUIRED') {
    limits.add(result.analysisPlan.swagger==='REQUIRED'?'REQUIRED_SPEC_WITHHELD':'SPEC_WITHHELD');
  }
  data.limitations=[...limits];
  return [dataSchema.parse(data),specSchema.parse(spec)];
}
