import { z } from 'zod';
import type { SanitizedTransactionContext } from '../sanitization/safe-transaction.js';
import { formats } from '../sanitization/formats.js';
import { categories } from './contracts.js';

type Event = SanitizedTransactionContext['timeline'][number];
type Fact = SanitizedTransactionContext['evidence'][number]['facts'][number];
const aceTypes = ['ACE_HTTP_REQUEST','ACE_REQUEST','PROVIDER_REQUEST','PROVIDER_RESPONSE','ACE_RESPONSE','UNKNOWN'] as const;
const scope = {
  source:z.enum(['APIC','ACE']),
  eventType:z.enum(['APIC_TRANSACTION',...aceTypes]),
  path:z.string().max(256).regex(/^\/(raw|metadata|latency)(?:\/(?:@?(?:\{[A-Za-z0-9_.%~-]{1,160}\})?[A-Za-z][A-Za-z0-9_.-]{0,63}|#text|\[\]))+$/),
  format:z.enum(formats),
  category:z.enum(categories).exclude(['UNKNOWN']),
  contractRelevant:z.boolean(),
};
const rule = z.union([
  z.strictObject({...scope,code:z.union([z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/),z.number().int().safe()])}),
  z.strictObject({...scope,templateId:z.string().regex(/^[A-Z][A-Z0-9_]{0,47}$/)}),
]).refine(r => (r.source === 'APIC') === (r.eventType === 'APIC_TRANSACTION'));
type Rule = z.infer<typeof rule>;
const maxRules = 128;
const schema = z.array(rule).max(maxRules);

function key(source:string, type:string, path:string, format:string, template:string|undefined, value:Fact['value']) {
  return JSON.stringify([source,type,path,format,template ? 'template' : 'code',template ?? value]);
}

// Compile a trusted configuration once. The lookup table never exposes mutable rules or input facts.
export function createDiagnosticRegistry(config:unknown) {
  if (!Array.isArray(config) || config.length > maxRules) throw new TypeError('Invalid diagnostic registry');
  const parsed = schema.safeParse(config);
  if (!parsed.success) throw new TypeError('Invalid diagnostic rule');
  const table = new Map<string,Readonly<Rule>>();
  for (const r of parsed.data) {
    const id = key(r.source,r.eventType,r.path,r.format,'templateId' in r ? r.templateId : undefined,
      'code' in r ? r.code : null);
    if (table.has(id)) throw new TypeError('Duplicate diagnostic selector');
    table.set(id,Object.freeze(r));
  }
  return (event:Event,fact:Fact) => table.get(key(event.source,event.eventType,fact.path,fact.format,fact.templateId,fact.value));
}

// Compatibility examples only. An explicit configuration replaces this entire set.
const examples: Record<string,Rule['category']> = {
  VALIDATION:'REQUEST_VALIDATION', FORMAT:'REQUEST_FORMAT', AUTHN:'AUTHENTICATION', AUTHZ:'AUTHORIZATION',
  THROTTLE:'RATE_LIMIT', ROUTE:'ROUTING', REJECT:'BUSINESS_REJECTION', MAPPING:'TRANSFORMATION_OR_MAPPING',
  CONTRACT_MAPPING:'TRANSFORMATION_OR_MAPPING', CONNECT:'CONNECTIVITY', TIMEOUT:'TIMEOUT',
  PROVIDER:'PROVIDER_ERROR', INTERNAL:'INTERNAL_TECHNICAL_ERROR',
};
const defaults = createDiagnosticRegistry(['APIC_TRANSACTION',...aceTypes].flatMap(eventType => {
  const base = {source:eventType === 'APIC_TRANSACTION' ? 'APIC' : 'ACE',eventType,format:'json'};
  return [
    ...Object.entries(examples).map(([suffix,category]) => ({...base,path:'/raw/errorCode',code:'DEMO_'+suffix,
      category,contractRelevant:['VALIDATION','FORMAT','CONTRACT_MAPPING'].includes(suffix)})),
    {...base,path:'/raw/message',templateId:'DEMO_REJECTION',category:'BUSINESS_REJECTION',contractRelevant:false},
  ];
}));

export function diagnosticMatcher(config:unknown) {
  return config === undefined ? defaults : createDiagnosticRegistry(config);
}
