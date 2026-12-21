import { getLogger } from '../observability/context.js';
import { redactText } from '../redact.js';
import { normalizedKey } from '../credentials.js';
import { ProtectionScope } from './shape.js';
import { acceptsTransition, sourceFormat, childPath, transactionRuleFor, type Policy, type TransactionRule } from './policy.js';
import { Budget, decode, headers, type Format } from './formats.js';
import { category, Registry, type Category } from './protected-values.js';
import { matchTemplate, renderTemplate, type Template } from './templates.js';

export const warnings = ['RAW_LIMIT','LIMIT','PARSE_FAILED','UNSUPPORTED','DENIED','REDACTED','UNVERIFIED','CONFLICT',
  'TEMPLATE_REJECTED','FORMAT_MISMATCH'] as const;
type Warning = typeof warnings[number];
type Scalar = string | boolean | number | null;
export type Fact = { path: string; format: Format; trail: Format[]; value: Scalar; positions: number[];
  templateId?: string; parameters?: string[] };
type Pending = { facts: Fact[]; path: string; format: Format; trail: Format[]; positions: number[];
  value: Scalar; captures?: string[] };
function unsafe(text: string) {
  return redactText(text, []) !== text ||
    /\b(?:bearer|basic)\s|-----BEGIN|\[\w+_\w+\]|\beyJ[\w-]+\.[\w-]+\.|[\r\n\0]/i.test(text);
}
function receipt(id: string, fact: Fact) {
  return JSON.stringify([id, fact.path, fact.format, fact.trail, fact.positions, fact.value, fact.templateId, fact.parameters]);
}

// Only the XML decoder may create expanded names in an eligible path.
const localName = (key: string) => key.replace(/^@?\{[^}]+\}/, '');
export class Dispatcher {
  #incomplete = false;
  get incomplete() { return this.#incomplete; }
  #scope = new ProtectionScope();
  #references = new Map<string,string>();
  #issued = new Set<string>();
  #receipts = new Set<string>();
  #pending: Pending[] = [];
  #rules = new Map<string,TransactionRule | undefined>();
  #registry: Registry;
  #custom: Set<string>;
  readonly codes = new Set<Warning>();
  readonly counts = { retained: 0, redacted: 0, pseudonymized: 0, dropped: 0, unsupported: 0, failures: 0,
    limits: 0, templatesMatched: 0, templatesRejected: 0 };
  constructor(readonly policy: Policy, readonly budget: Budget, secrets: string[], additional = '') {
    this.#registry = new Registry(budget);
    this.#custom = new Set(additional.split(',').map(normalizedKey).filter(Boolean));
    try { for (const s of secrets) this.#registry.add(s, 'configured'); }
    catch (e) { this.clear(); throw e; }
  }
  clear() {
    const {structured,standalone,assignment,ignored}=this.#registry.discovery;
    if (structured || standalone || assignment || ignored) {
      getLogger()?.emit('debug','DIAGNOSTIC',{module:'protected-values',functionName:'discover',
        stage:'DISCOVERY',category:'credential',structured,standalone,assignment,ignored,
        reasonCode:structured || standalone || assignment?'AUTH_CONTEXT_FOUND':'SCHEME_WITHOUT_CONTEXT'});
    }
    this.#scope.clear(); this.#registry.clear(); this.#references.clear(); this.#issued.clear();
    this.#pending.length = 0; this.#rules.clear(); this.#receipts.clear(); this.#custom.clear();
  }
  private restricted(key: string) { return category(key) === 'credential' || this.#custom.has(normalizedKey(key)); }
  private rule(path: string) {
    this.budget.charge(path.length);
    if (!this.#rules.has(path)) {
      this.budget.charge((1 + this.policy.rules.length + (this.policy.transactionRules?.length ?? 0)) * path.length);
      this.#rules.set(path, transactionRuleFor(this.policy,path));
    }
    return this.#rules.get(path);
  }
  omit(code: Warning) {
    if (['LIMIT','RAW_LIMIT','PARSE_FAILED','UNSUPPORTED'].includes(code)) this.#incomplete = true;
    this.codes.add(code); this.counts.dropped++;
    if (code === 'REDACTED') this.counts.redacted++;
    if (code === 'PARSE_FAILED') this.counts.failures++;
    if (code === 'UNSUPPORTED') this.counts.unsupported++;
    if (code === 'TEMPLATE_REJECTED') this.counts.templatesRejected++;
    if (code === 'LIMIT' || code === 'RAW_LIMIT') this.counts.limits++;
  }
  private pseudonym(ns: string, value: unknown) {
    if (typeof value !== 'string' && !(typeof value === 'number' && Number.isSafeInteger(value))) return;
    const text = String(value);
    if (!/^[A-Za-z0-9_.:-]{1,128}$/.test(text) || unsafe(text) || this.#registry.matches(text,true)) return;
    const key = ns + ':' + text;
    const previous = this.#references.get(key);
    if (previous) return previous;
    if (this.#references.size >= this.budget.limits.mappings) this.budget.stop();
    const ref = '[' + ns + '_' + this.#scope.reference(key).slice(6) + ']';
    this.#references.set(key, ref); this.#issued.add(ns + ':' + ref);
    return ref;
  }

  collectRaw(data: unknown, source: 'APIC' | 'ACE', facts: Fact[], eligible = true) {
    this.collect(data, '/raw', 'json', facts, 0, 0, [], [], eligible, undefined, source === 'APIC');
  }

  // Pass one visits even denied containers. Only approved scalar candidates are staged.
  collect(data: unknown, path: string, format: Format, facts: Fact[], depth = 0, layer = 0,
    positions: number[] = [], trail: Format[] = [], eligible = true, inherited?: Category, apicRoot = false) {
    const b = this.budget;
    try {
      b.node(depth);
      const key = localName(path.split('/').at(-1)!);
      const rule = this.rule(path);
      const restricted = this.restricted(key) || (format === 'headers' && key === 'x-ibm-client-id');
      const apicHeaders = format !== 'headers' && /^(request_http|response_http|backend_request|backend_response)_headers$/i.test(key);
      const denied = !rule || rule.action === 'exclude' || rule.action === 'redact';
      const sensitivity = restricted || inherited === 'credential' ? 'credential' :
        category(key) ?? inherited ?? (rule?.action === 'pseudonymize' || rule?.action === 'redact' ||
          rule?.action === 'exclude' ? 'identifier' : undefined);
      const nested = rule?.action === 'sanitize_nested' ? rule : undefined;
      if (eligible && (restricted || denied)) this.omit(restricted || rule?.action === 'redact' ? 'REDACTED' : 'DENIED');
      eligible = eligible && !restricted && !denied;
      if (nested && (nested.source ?? sourceFormat(path)) !== format) {
        if (eligible) this.omit('FORMAT_MISMATCH');
        eligible = false;
      }
      if (typeof data === 'string' || typeof data === 'number') {
        if (sensitivity) this.#registry.add(data, sensitivity);
        if (typeof data === 'string') { b.text(data); this.#registry.discover(data,sensitivity==='credential'); }
        if (sensitivity === 'credential') {
          if (typeof data !== 'string' || !/^\s*[<{"[]/.test(data)) return;
          eligible = false;
        }
      }
      if (apicHeaders && nested?.format !== 'headers') eligible = false;
      if (!apicHeaders && rule?.action === 'sanitize_template' && typeof data === 'string' && rule.format === format) {
        b.charge(data.length + rule.template.length);
        const captures = matchTemplate(rule,data);
        if (!captures) {
          this.omit('TEMPLATE_REJECTED');
          eligible = false;
        } else {
          for (const [i,p] of rule.parameters.entries()) {
            const kind = this.restricted(p.name) ? 'credential' : category(p.name);
            if (kind || p.action !== 'allow') this.#registry.add(captures[i], kind ?? 'identifier');
          }
          if (eligible) this.#pending.push({ facts, path, format, positions, trail, value:null, captures });
          return;
        }
      }
      if (eligible && rule && (rule.action === 'allow' || rule.action === 'pseudonymize')) {
        if (rule.format !== format) { this.omit('FORMAT_MISMATCH'); eligible = false; }
        else if (typeof data === 'string' && /^\s*[<{"[]/.test(data)) {
          this.omit('DENIED');
          eligible = false;
        } else if (data === null || typeof data === 'number' || typeof data === 'string' || typeof data === 'boolean') {
          this.#pending.push({ facts, path, format, trail, positions, value:data });
          return;
        } else { this.omit('DENIED'); eligible = false; }
      }
      if (eligible && !nested) { this.omit('FORMAT_MISMATCH'); eligible = false; }
      let kind = format;
      const mode = apicHeaders ? 'headers' : nested?.format ?? (/headers?$/i.test(key) ? 'headers' :
        /^(uri|url|uri_path|request_uri)$/i.test(key) ? 'uri' : 'auto');
      if (typeof data === 'string') {
        if (mode === 'structure' || (!nested && mode === 'auto' && !/^\s*[<{"[]/.test(data))) {
          if (nested || /(?:^|_)(?:body|payload)$/i.test(key)) this.omit('UNSUPPORTED');
          return;
        }
        do {
          if (++layer > b.limits.layers) throw new RangeError();
          [data, kind] = decode(data as string, mode, b, depth, value => this.#registry.add(value,'credential'));
          if (typeof data === 'string') b.text(data);
        } while (typeof data === 'string');
      } else if (mode === 'xml' || mode === 'uri') {
        if (eligible) this.omit('UNSUPPORTED');
        eligible = false;
      }
      if (mode === 'headers' && kind !== 'headers') { data = headers(data,b); kind = 'headers'; }
      if (!data || typeof data !== 'object') {
        if (eligible) this.omit('UNSUPPORTED');
        return;
      }
      if (eligible && nested && !acceptsTransition(nested,format,kind)) {
        this.omit('FORMAT_MISMATCH');
        eligible = false;
      }
      const route = [...trail,kind];
      if (Array.isArray(data)) {
        b.collection(data.length);
        for (const [i,v] of data.entries())
          this.collect(v, path + '/[]', kind, facts, depth+1, layer, [...positions,i], route, eligible, sensitivity);
      } else {
        const keys = Object.keys(data);
        b.collection(keys.length);
        for (const k of keys) {
          const descriptor = Object.getOwnPropertyDescriptor(data,k);
          if (!descriptor || !('value' in descriptor)) throw new Error();
          // APIC uses an exact empty string for an absent top-level body.
          if (apicRoot && descriptor.value === '' && /^(backend_)?(request|response)_body$/.test(k)) {
            b.node(depth + 1);
            continue;
          }
          const expanded = kind === 'xml' && /^@?\{[^}]+\}/.test(k);
          const field = expanded ? localName(k) : k;
          const safe = /^[#@]?[a-zA-Z][a-zA-Z0-9_.-]{0,63}$/.test(field) && !/^(constructor|prototype)$/i.test(field);
          if (!safe) this.omit('DENIED');
          this.collect(descriptor.value, childPath(path,safe ? k : '?'), kind, facts, depth+1, layer, positions,
            route, eligible && safe, this.restricted(field) ? 'credential' : sensitivity ?? category(field));
        }
      }
    } catch (error) {
      if (b.exhausted) throw error;
      if (error instanceof RangeError) this.omit('LIMIT');
      else if (error instanceof TypeError) this.omit('UNSUPPORTED');
      else if (error instanceof SyntaxError || error instanceof URIError) this.omit('PARSE_FAILED');
      else throw error;
    }
  }

  responseGuard() { return this.#registry.responseGuard(); }
  containsProtected(text:string, structural=false) { return this.#registry.containsProtected(text,structural); }

  private approved(value: Scalar, approved: Scalar[]) {
    return approved.includes(value) && !unsafe(String(value)) && !this.#registry.matches(value);
  }
  private template(rule: Template, captures: string[]) {
    const parameters: string[] = [];
    for (const [i,p] of rule.parameters.entries()) {
      const value = captures[i]!;
      if (this.restricted(p.name) && p.action !== 'redact') return;
      const safe = p.action === 'redact' ? '[REDACTED]' : p.action === 'allow' ?
        (this.approved(value,p.values) ? value : undefined) : this.pseudonym(p.namespace,value);
      if (!safe) return;
      parameters.push(safe);
    }
    const value = renderTemplate(rule,parameters);
    if (unsafe(rule.template) || this.#registry.matches(value) || this.#registry.matches(rule.templateId)) return;
    return { templateId: rule.templateId, parameters, value };
  }
  enforce(ids: Map<Fact[],string>) {
    if (this.incomplete) {
      this.counts.dropped += this.#pending.length;
      this.#pending.length = 0;
      return;
    }
    for (const {facts,path,format,trail,positions,value,captures} of this.#pending) {
      this.budget.node(0);
      const rule = this.rule(path);
      const base = { path, format, trail, positions };
      let fact: Fact | undefined;
      if (rule?.action === 'allow' && !path.split('/').map(localName).some(category) && this.approved(value,rule.values)) {
        fact = { ...base, value }; this.counts.retained++;
      } else if (rule?.action === 'pseudonymize') {
        const ref = this.pseudonym(rule.namespace,value);
        if (ref) { fact = { ...base, value:ref }; this.counts.pseudonymized++; }
      } else if (rule?.action === 'sanitize_template' && captures) {
        const result = this.template(rule,captures);
        if (result) { fact = { ...base, ...result }; this.counts.templatesMatched++; }
      }
      if (!fact) { this.omit(captures ? 'TEMPLATE_REJECTED' : 'REDACTED'); continue; }
      this.#receipts.add(receipt(ids.get(facts)!,fact));
      facts.push(fact);
    }
  }

  valid(id: string, fact: Fact) {
    this.budget.node(0);
    if (!this.#receipts.has(receipt(id,fact))) return false;
    const parts = fact.path.split('/').slice(1);
    if (parts.some(k => this.restricted(localName(k))) || parts.filter(k => k === '[]').length !== fact.positions.length ||
        fact.trail.length !== parts.length - 1 || fact.trail.at(-1) !== fact.format) return false;
    let source: Format = parts[0] === 'raw' ? 'json' : parts[0] === 'metadata' ? 'metadata' : 'latency';
    for (const [i,kind] of fact.trail.entries()) {
      const parent = this.rule('/' + parts.slice(0,i+1).join('/'));
      if (parent?.action !== 'sanitize_nested' || !acceptsTransition(parent,source,kind)) return false;
      source = kind;
    }
    const rule = this.rule(fact.path);
    if (!rule || !('format' in rule) || rule.format !== fact.format) return false;
    if (rule.action === 'pseudonymize') return this.#issued.has(rule.namespace + ':' + fact.value);
    if (rule.action === 'allow') return !parts.map(localName).some(category) && this.approved(fact.value,rule.values);
    if (rule.action !== 'sanitize_template' || rule.templateId !== fact.templateId ||
        !fact.parameters || fact.parameters.length !== rule.parameters.length ||
        fact.value !== renderTemplate(rule,fact.parameters) || this.#registry.matches(fact.value) ||
        this.#registry.matches(rule.templateId)) return false;
    return rule.parameters.every((p,i) => {
      const v = fact.parameters![i]!;
      if (p.action === 'redact') return v === '[REDACTED]';
      return p.action === 'allow' ? this.approved(v,p.values) : this.#issued.has(p.namespace + ':' + v);
    });
  }
}
