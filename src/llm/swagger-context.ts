import { record } from '../sanitization/validation.js';

type ObjectMap=Record<string,unknown>;
type Selector={path:string;method:string;statusCode:number};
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

// Copy only reachable contract objects. Dictionary keys are user data, not OpenAPI keywords.
export function extractSwaggerContext(spec:unknown,{path,method,statusCode}:Selector):ObjectMap|undefined {
  if (statusCode!==400 && statusCode!==422) return;
  try {
    if (!record(spec) || !record(spec.paths)) return;
    const legacy=spec.swagger==='2.0' && !('openapi' in spec);
    if (!legacy && ('swagger' in spec || typeof spec.openapi!=='string' || !/^3\.\d+\.\d+$/.test(spec.openapi))) return;
    const key=selectPath(spec.paths,path,legacy?spec.basePath:undefined);
    const verb=method.toLowerCase();
    if (!key || !/^(get|put|post|delete|options|head|patch|trace)$/.test(verb)) return;
    const item=spec.paths[key];
    if (!record(item) || '$ref' in item || !record(item[verb])) return;
    const op=item[verb];
    const pending=new Set<string>();
    function copy(value:unknown,role=''):unknown {
      if (Array.isArray(value)) return value.map(v=>copy(v));
      if (!record(value)) return value;
      const dictionary=dictionaries.has(role);
      const entries:[string,unknown][]=[];
      for (const [name,v] of Object.entries(value)) {
        if (!dictionary && (metadata.has(name) || /^x-/i.test(name))) continue;
        if (!dictionary && name==='$ref') {
          if (typeof v!=='string') throw Error();
          pending.add(v);
        }
        if (role==='mapping' && typeof v==='string') pending.add(v.startsWith('#')?v:'#/components/schemas/'+v);
        entries.push([name,dictionary?copy(v):literal.has(name)?structuredClone(v):copy(v,name)]);
      }
      return Object.fromEntries(entries);
    }
    const operation:ObjectMap={}, selected:ObjectMap={[verb]:operation};
    for (const [source,target] of [[item,selected],[op,operation]] as const) {
      if ('parameters' in source) {
        if (!Array.isArray(source.parameters) || !source.parameters.every(record)) return;
        target.parameters=copy(source.parameters);
      }
    }
    if (typeof op.description==='string') operation.description=op.description;
    if ('requestBody' in op) {
      if (!record(op.requestBody)) return;
      operation.requestBody=copy(op.requestBody);
    }
    if ('responses' in op) {
      const responses=op.responses;
      if (!record(responses)) return;
      const code=String(statusCode);
      const chosen=!legacy && !(code in responses)?'4XX':code;
      const errors:ObjectMap={};
      for (const name of [chosen,'default']) if (Object.hasOwn(responses,name)) {
        if (!record(responses[name])) return;
        errors[name]=copy(responses[name]);
      }
      if (Object.keys(errors).length) operation.responses=errors;
    }
    const result:ObjectMap={...(legacy?{swagger:spec.swagger}:{openapi:spec.openapi}),paths:{[key]:selected}};
    // Set iteration includes newly discovered dependencies and visits cycles only once.
    for (const ref of pending) {
      if (!ref.startsWith('#/')) return;
      const parts=decodeURIComponent(ref.slice(2)).split('/').map(p=>{
        if (!p || /~(?![01])/.test(p)) throw Error();
        return p.replaceAll('~1','/').replaceAll('~0','~');
      });
      if (legacy ? !['definitions','parameters','responses'].includes(parts[0]!) :
          parts[0]!=='components'||!['schemas','parameters','requestBodies','responses','headers'].includes(parts[1]!)) return;
      const root=legacy?2:3;
      if (parts.length<root) return;
      let source:unknown=spec, target=result;
      for (const part of parts.slice(0,root-1)) {
        if (!record(source) || !Object.hasOwn(source,part)) return;
        source=source[part];
        if (!Object.hasOwn(target,part)) target[part]=Object.create(null);
        target=target[part] as ObjectMap;
      }
      const name=parts[root-1]!;
      if (!record(source) || !Object.hasOwn(source,name)) return;
      const obj=source[name];
      if (!record(obj) && typeof obj!=='boolean') return;
      if (!Object.hasOwn(target,name)) target[name]=copy(obj);
      let resolved:unknown=target[name];
      for (const part of parts.slice(root)) {
        if (!record(resolved) || !Object.hasOwn(resolved,part)) return;
        resolved=resolved[part];
      }
    }
    return result;
  } catch { return undefined; }
}
