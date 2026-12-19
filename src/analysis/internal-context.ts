import { z } from 'zod';
import { transactionAnalysisInput } from '../contracts.js';
import { parseSplunkResponse } from '../splunk.js';
import { splunkIndex, eventLimit, byteLimit } from '../splunk-search.js';
import { buildTransactionContext } from '../transaction/context-builder.js';
import { diagnosticMetadata, type SanitizedTransactionContext } from '../sanitization/safe-transaction.js';
import { Budget, decode, headers, xmlDocument, type Format } from '../sanitization/formats.js';
import { childPath, policySchema, type Policy } from '../sanitization/policy.js';
import { templateFields, validTemplate, matchTemplate } from '../sanitization/templates.js';
import type { Fact } from '../sanitization/transaction-policy.js';

const settings = z.strictObject({
  SPLUNK_INDEX_APIC:splunkIndex, SPLUNK_INDEX_ACE:splunkIndex, SPLUNK_MAX_EVENTS:eventLimit,
  SPLUNK_MAX_RESPONSE_BYTES:byteLimit, mode:z.enum(['error-details','full-details']).default('error-details'),
}).refine(v=>v.SPLUNK_INDEX_ACE !== v.SPLUNK_INDEX_APIC);
const template = z.strictObject({...templateFields,templateId:z.string().regex(/^[A-Z][A-Z0-9_]{0,47}$/)}).refine(validTemplate);
const snapshots = new WeakSet<object>();
const issued = new WeakSet<object>();
export type InternalView = Pick<SanitizedTransactionContext,'timeline'|'aceTransactions'|'errorEvents'|'dataAvailability'|'evidence'>
  & {readonly partial:boolean};
export const isInternal = (v:unknown):v is InternalView => typeof v === 'object' && !!v && issued.has(v);

export function immutable<T>(v:T):T {
  if (v && typeof v === 'object') {
    for (const item of Object.values(v)) immutable(item);
    Object.freeze(v);
  }
  return v;
}

// Only accept the bounded transport representation. No caller-supplied (context, store) pair.
export function normalizeInternal(text:string, transactionId:string, mapping:unknown, limits:Policy['limits'],
  trustedTemplates:unknown = [], linkTransactions: false|'transaction_id'|'global_transaction_id' = false) {
  const m = settings.parse(mapping);
  limits=policySchema.shape.limits.parse(limits);
  transactionAnalysisInput.parse({transaction_id:transactionId});
  if (typeof text !== 'string' || Buffer.byteLength(text)>m.SPLUNK_MAX_RESPONSE_BYTES ||
      !Array.isArray(trustedTemplates) || trustedTemplates.length>32) throw new RangeError();
  const templates = z.array(template).max(32).parse(trustedTemplates);
  if (new Set(templates.map(t=>t.templateId)).size !== templates.length) throw new TypeError();
  const rows = parseSplunkResponse(text,m.SPLUNK_MAX_EVENTS);
  const {context:c,evidence:store} = buildTransactionContext(rows,transactionId,m,m.mode,'CHECKED',linkTransactions ? limits : undefined,linkTransactions==='transaction_id');
  store.seal();
  const limited = new Set(c.normalizationWarnings.filter(w=>w.code==='RAW_LIMIT').map(w=>w.eventId));
  const metadata = diagnosticMetadata.parse({
    timeline:c.timeline.map(e=>({
      eventId:e.id,source:e.source,eventType:e.eventType,details:e.detailAvailability,
      httpStatus:e.httpStatus,certainty:e.statusCertainty,
      observations:e.statusObservations.map(o=>({field:o.field,semantics:o.semantics,candidates:o.statusCandidates})),
      latency:e.latency.map(l=>({field:l.field,interpretation:l.interpretation,
        durationMs:l.durationMs !== undefined && l.durationMs<=86400000 ? l.durationMs : undefined})),
    })),
    aceTransactions:c.aceTransactions.map((g,i)=>({groupRef:'ace:'+(i+1),eventIds:g.eventIds})),
    errorEvents:c.errorEvents.map(e=>({eventId:e.eventId,indicators:e.indicators.map(i=>({
      field:i.field,type:i.type,certainty:i.certainty}))})), dataAvailability:c.dataAvailability,
  });
  // Limits are shared across the transaction. No release policy is consulted during inspection.
  const budget = new Budget({version:1,defaultAction:'exclude',freeText:'exclude',rules:[],limits});
  const evidence:{eventId:string;facts:Fact[]}[] = [];
  let partial = false;
  for (const e of c.events) {
    if (e.source==='UNKNOWN') continue;
    if (limited.has(e.id)) { partial=true; continue; }
    const row = store.original(e.id)!;
    const facts:Fact[] = [];
    function visit(value:unknown,path:string,format:Format,trail:Format[]=[],positions:number[]=[],layer=0) {
      const depth = trail.length;
      budget.node(depth);
      budget.charge(path.length);
      if (path.length>256) throw new RangeError();
      const name = path.split('/').at(-1)!;
      if (typeof value==='string') budget.text(value);
      if (/headers?$/i.test(name) && format!=='headers' && value && typeof value==='object') {
        value=headers(value,budget); format='headers';
      }
      while (typeof value==='string' && (/^\s*[<{"[]/.test(value) ||
          (format!=='headers' && /headers?$/i.test(name)) || /^(uri|uri_path|request_uri)$/.test(name))) {
        if (++layer>budget.limits.layers) throw new RangeError();
        const mode = /headers?$/i.test(name) ? 'headers' : /^(uri|uri_path|request_uri)$/.test(name) ? 'uri' : 'auto';
        if (mode==='auto' && value.trimStart().startsWith('<')) {
          budget.parse();
          value=xmlDocument(value.trim(),budget,depth,'internal');
          format='xml';
        } else [value,format]=decode(value,mode,budget,depth);
        if (typeof value==='string') budget.text(value);
      }
      if (value && typeof value==='object') {
        const keys=Object.keys(value);
        budget.collection(keys.length);
        for (const k of keys) {
          try {
            if (Array.isArray(value)) visit(value[Number(k)],path+'/[]',format,[...trail,format],[...positions,Number(k)],layer);
            else visit((value as Record<string,unknown>)[k],childPath(path,k),format,[...trail,format],positions,layer);
          } catch (err) {
            if (budget.exhausted) throw err;
            partial=true;
          }
        }
      } else if (typeof value==='string' || typeof value==='number') {
        const fact = {path,format,trail,positions,value};
        facts.push(fact);
        if (typeof value==='string') for (const t of templates) {
          budget.charge(value.length+t.template.length);
          if (matchTemplate(t,value)) {
            budget.node(depth);
            facts.push({...fact,templateId:t.templateId});
          }
        }
      }
    }
    const raw = typeof row._raw==='string' ? [row._raw] : row._raw ?? [];
    for (const part of raw) budget.input(part);
    const parsed=store.parsed(e.id);
    if (parsed.length === raw.length) {
      for (const doc of parsed) visit(doc,'/raw','json');
    } else if (raw.length===1 && /^\s*(?:<|"|\{\s*')/.test(raw[0]!)) {
      try { visit(raw[0],'/raw','json'); }
      catch (err) { if (budget.exhausted) throw err; partial=true; }
    } else partial=true;
    visit({errorCode:row.error_code,errorMessage:row.error_message,returnCode:row.returnCode},'/metadata','metadata');
    evidence.push({eventId:e.id,facts});
  }
  const view:InternalView = {...metadata,evidence,partial};
  // Make private payloads non-enumerable prior to freezing (including accidental spreads).
  Object.defineProperty(view,'evidence',{enumerable:false});
  immutable(evidence);
  immutable(view);
  issued.add(view);
  // Private views and the normalized bundle are never JSON documents.
  const snapshot={view,context:immutable(c),evidence:store,limited:(id:string)=>limited.has(id)};
  for (const k of Object.keys(snapshot)) Object.defineProperty(snapshot,k,{enumerable:false});
  snapshots.add(snapshot);
  return Object.freeze(snapshot);
}
export function verifySnapshot(s:InternalSnapshot) {
  if (!snapshots.has(s) || !s.evidence.belongsTo(s.context)) throw new TypeError('Invalid snapshot');
}
export type InternalSnapshot = ReturnType<typeof normalizeInternal>;
