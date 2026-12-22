import { childPath } from '../sanitization/policy.js';
import { record } from '../sanitization/validation.js';

type ObjectMap=Record<string,unknown>;
type Selector={path:string;method:string;statusCode:number;uri?:string;reportErrors?:boolean};
const metadata=new Set(['info','host','basePath','servers','schemes','consumes','produces','securityDefinitions',
  'security','securitySchemes','externalDocs','tags','examples','example','links','callbacks','operationId','summary']);
const dictionaries=new Set(['properties','patternProperties','dependentSchemas','dependencies','$defs','definitions',
  'headers','content','mapping','dependentRequired']);
const literal=new Set(['default','enum','const','required']);

function selectPath(paths:ObjectMap,url:string,base:unknown) {
  const actual=url.split(/[?#]/,1)[0]!;
  if (!actual.startsWith('/')) return;
  const prefix=typeof base==='string'?base.replace(/\/$/,''):'';
  const relative=prefix && actual.startsWith(prefix+'/')?actual.slice(prefix.length):actual;
  const keys=Object.keys(paths).filter(k=>k.startsWith('/'));
  const exact=keys.filter(k=>k===actual || k===relative);
  if (exact.length) return exact.length===1?exact[0]:undefined;
  const matches=keys.filter(k=>[actual,relative].some(candidate=>{
    const parts=candidate.split('/'), template=k.split('/');
    return parts.length===template.length && template.every((part,i)=>
      part===parts[i] || (!!parts[i] && /^\{[^{}]+\}$/.test(part)));
  }));
  return matches.length===1?matches[0]:undefined;
}

function pointer(ref:unknown,legacy:boolean) {
  if (typeof ref!=='string' || !ref.startsWith('#/') || ref.includes('#',1)) throw new ReferenceError();
  const parts=decodeURIComponent(ref.slice(2)).split('/').map(p=>{
    if (!p || /~(?![01])/.test(p)) throw new ReferenceError();
    const key=p.replaceAll('~1','/').replaceAll('~0','~');
    if (['__proto__','constructor','prototype'].includes(key)) throw new ReferenceError();
    return key;
  });
  if (legacy ? !['definitions','parameters','responses'].includes(parts[0]!) :
      parts[0]!=='components'||!['schemas','parameters','requestBodies','responses','headers'].includes(parts[1]!))
    throw new ReferenceError();
  return parts;
}

// Keep the original pointer for policy checks even when a selected object is referenced.
export function resolveContractObject(spec:ObjectMap,value:unknown,path:string,kind:string) {
  const seen=new Set<unknown>();
  while (record(value) && '$ref' in value) {
    if (seen.has(value) || seen.size>=24) throw new ReferenceError();
    // A 3.1 reference can carry additional constraints. Never project the
    // referenced schema alone when doing so would discard sibling semantics.
    if (kind==='schemas' && String(spec.openapi).startsWith('3.1.') &&
        Object.keys(value).some(k=>!['$ref','description','title'].includes(k))) throw new ReferenceError();
    seen.add(value);
    const parts=pointer(value.$ref,spec.swagger==='2.0');
    if (parts[spec.swagger==='2.0'?0:1]!==kind) throw new ReferenceError();
    value=spec;
    path='/spec';
    for (const part of parts) {
      if (Array.isArray(value) && /^(0|[1-9]\d*)$/.test(part) && Object.hasOwn(value,part)) {
        value=value[Number(part)];
        path=childPath(path,part);
        continue;
      }
      if (!record(value) || !Object.hasOwn(value,part)) throw new ReferenceError();
      value=value[part];
      path=childPath(path,part);
    }
  }
  if (!record(value)) throw new ReferenceError();
  return {value,path};
}

function parameters(spec:ObjectMap,source:ObjectMap) {
  const values=new Map<string,ObjectMap>();
  if (!('parameters' in source)) return values;
  if (!Array.isArray(source.parameters)) throw new TypeError();
  for (const param of source.parameters) {
    if (!record(param)) throw new TypeError();
    const {value:p}=resolveContractObject(spec,param,'','parameters');
    if (typeof p.name!=='string'||!p.name||typeof p.in!=='string'||!p.in) throw new TypeError();
    const key=JSON.stringify([p.in,p.name]);
    if (values.has(key)) throw new TypeError();
    values.set(key,param);
  }
  return values;
}

// Copy only reachable contract objects. Dictionary keys are user data, not OpenAPI keywords.
export function extractSwaggerContext(spec:unknown,{path,method,statusCode,uri,reportErrors}:Selector):ObjectMap|undefined {
  if (statusCode!==400 && statusCode!==422) return;
  try {
    if (!record(spec) || !record(spec.paths)) return;
    if (Buffer.byteLength(JSON.stringify(spec))>128000) return;
    const legacy=spec.swagger==='2.0' && !('openapi' in spec);
    if (!legacy && ('swagger' in spec || typeof spec.openapi!=='string' || !/^3\.[01]\.\d+$/.test(spec.openapi))) return;
    const key=selectPath(spec.paths,path,legacy?spec.basePath:undefined);
    if (uri!==undefined && selectPath(spec.paths,uri,legacy?spec.basePath:undefined)!==key) return;
    const verb=method.toLowerCase();
    if (!key || !/^(get|put|post|delete|options|head|patch|trace)$/.test(verb)) return;
    const item=spec.paths[key];
    if (!record(item) || '$ref' in item || !record(item[verb])) return;
    const op=item[verb];
    const pending=new Set<string>();
    let nodes=0;
    function copy(value:unknown,role='',depth=0):unknown {
      if (++nodes>20000 || depth>24) throw new RangeError();
      if (Array.isArray(value)) return value.map(v=>copy(v,'',depth+1));
      if (!record(value)) return value;
      const dictionary=dictionaries.has(role);
      const entries:[string,unknown][]=[];
      for (const [name,v] of Object.entries(value)) {
        if (!dictionary && (metadata.has(name) || /^x-/i.test(name))) continue;
        if (!dictionary && ['$id','$dynamicRef','$recursiveRef','$anchor','$dynamicAnchor','$schema'].includes(name)) throw new ReferenceError();
        if (!dictionary && name==='$ref') {
          if (typeof v!=='string') throw new ReferenceError();
          const kind=pointer(v,legacy)[legacy?0:1];
          if (role==='requestBody' && kind!=='requestBodies' ||
              role==='response' && kind!=='responses' ||
              role==='schema' && kind!==(legacy?'definitions':'schemas')) throw new ReferenceError();
          pending.add(v);
        }
        if (role==='mapping' && typeof v==='string') pending.add(v.startsWith('#')?v:'#/components/schemas/'+v);
        entries.push([name,dictionary?copy(v,'',depth+1):literal.has(name)?structuredClone(v):copy(v,name,depth+1)]);
      }
      return Object.fromEntries(entries);
    }
    const operation:ObjectMap={}, selected:ObjectMap={[verb]:operation};
    const inherited=parameters(spec,item), overrides=parameters(spec,op);
    for (const name of overrides.keys()) inherited.delete(name);
    if (inherited.size) selected.parameters=copy([...inherited.values()]);
    if (overrides.size) operation.parameters=copy([...overrides.values()]);
    if (typeof op.description==='string') operation.description=op.description;
    if ('requestBody' in op) {
      if (!record(op.requestBody)) return;
      operation.requestBody=copy(op.requestBody,'requestBody');
    }
    if ('responses' in op) {
      const responses=op.responses;
      if (!record(responses)) return;
      const code=String(statusCode);
      const chosen=!legacy && !(code in responses)?'4XX':code;
      const errors:ObjectMap={};
      for (const name of [chosen,'default']) if (Object.hasOwn(responses,name)) {
        if (!record(responses[name])) return;
        errors[name]=copy(responses[name],'response');
      }
      if (Object.keys(errors).length) operation.responses=errors;
    }
    const result:ObjectMap={...(legacy?{swagger:spec.swagger}:{openapi:spec.openapi}),paths:{[key]:selected}};
    if (legacy) for (const key of ['consumes','produces']) {
      const overridden=Object.hasOwn(op,key);
      const source=overridden?op:spec;
      if (!Object.hasOwn(source,key)) continue;
      const media=source[key];
      if (!Array.isArray(media)||!media.every(v=>typeof v==='string' && v.includes('/'))) return;
      (overridden?operation:result)[key]=[...media];
    }
    // Set iteration includes newly discovered dependencies and visits cycles only once.
    for (const ref of pending) {
      const parts=pointer(ref,legacy);
      const root=legacy?2:3;
      if (parts.length<root) throw new ReferenceError();
      let source:unknown=spec, target=result;
      for (const part of parts.slice(0,root-1)) {
        if (!record(source) || !Object.hasOwn(source,part)) throw new ReferenceError();
        source=source[part];
        if (!Object.hasOwn(target,part)) target[part]=Object.create(null);
        target=target[part] as ObjectMap;
      }
      const name=parts[root-1]!;
      if (!record(source) || !Object.hasOwn(source,name)) throw new ReferenceError();
      const obj=source[name];
      if (!record(obj) && typeof obj!=='boolean') throw new ReferenceError();
      if (!Object.hasOwn(target,name)) target[name]=copy(obj);
      let resolved:unknown=target[name];
      for (const part of parts.slice(root)) {
        if (Array.isArray(resolved) && /^(0|[1-9]\d*)$/.test(part) && Object.hasOwn(resolved,part)) {
          resolved=resolved[Number(part)];
          continue;
        }
        if (!record(resolved) || !Object.hasOwn(resolved,part)) throw new ReferenceError();
        resolved=resolved[part];
      }
      if (!record(resolved) && typeof resolved!=='boolean') throw new ReferenceError();
    }
    return result;
  } catch (error) { if (reportErrors) throw error; return undefined; }
}

// Bind the selected request and response to their source locations. Never use a
// compacted parameter index or a synthetic operation path as a permission key.
export function contractSources(context:ObjectMap,original:ObjectMap,method:string,status:number,media:string) {
  if (!record(context.paths)||!record(original.paths)) return;
  const route=Object.keys(context.paths)[0]!;
  const item=context.paths[route], source=original.paths[route];
  if (!record(item)||!record(source)) return;
  const verb=method.toLowerCase(), op=item[verb];
  if (!record(op)) return;
  const path=childPath('/spec/paths',route), base=path+'/'+verb;
  const legacy=context.swagger==='2.0';
  function mediaList(node:ObjectMap,path:string,key:string) {
    const values=node[key];
    if (Array.isArray(values)) return values.map((value,index)=>({value,path:path+'/'+key+'/'+index}));
    if (record(values)) return Object.keys(values).filter(v=>!/^x-/i.test(v))
      .map(value=>{
        if (!record(values[value])) throw new TypeError();
        return {value,path:childPath(path+'/'+key,value)};
      });
    return [];
  }
  const effective=(key:string)=>Object.hasOwn(op,key)?mediaList(op,base,key):mediaList(context,'/spec',key);
  let request=effective('consumes'),response=effective('produces');
  let schema:unknown, location:string;
  if (legacy) {
    if (!request.some(entry=>entry.value===media)) return;
    const bodies=[];
    for (const [level,prefix,raw] of [[item,path,source],[op,base,source[verb]]] as const) {
      if (!Array.isArray(level.parameters)) continue;
      if (!record(raw)) return;
      const all=[...parameters(original,raw)];
      for (const [key,param] of parameters(context,level)) {
        const index=all.findIndex(([k])=>k===key);
        if (index<0) return;
        const resolved=resolveContractObject(context,param,prefix+'/parameters/'+index,'parameters');
        if (resolved.value.in==='body') bodies.push(resolved);
      }
    }
    if (bodies.length!==1) return;
    schema=bodies[0]!.value.schema;
    location=bodies[0]!.path+'/schema';
  } else {
    if (!record(op.requestBody)) return;
    const body=resolveContractObject(context,op.requestBody,base+'/requestBody','requestBodies');
    request=mediaList(body.value,body.path,'content');
    const content=body.value.content;
    if (!record(content)||!record(content[media])) return;
    schema=content[media].schema;
    location=childPath(body.path+'/content',media)+'/schema';
    if (record(op.responses)) {
      const code=[String(status),'4XX','default'].find(k=>Object.hasOwn(op.responses as object,k));
      if (code) {
        const error=resolveContractObject(context,op.responses[code],base+'/responses/'+code,'responses');
        response=mediaList(error.value,error.path,'content');
      }
    }
  }
  if (!record(schema)) return;
  const root=resolveContractObject(context,schema,location,legacy?'definitions':'schemas');
  if (root.value.type!=='object' && root.value.type!=='array') return;
  // Path-level overrides can compact the extracted parameter array. Keep the
  // resolved schema paired with its original policy pointer.
  return {context,schema:root.value,typePath:root.path+'/type',request,response};
}
