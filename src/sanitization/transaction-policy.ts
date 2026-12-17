import { isSensitiveField } from '../observability/masking.js';
import { redactText } from '../redact.js';
import { ProtectionScope } from './shape.js';
import { childPath, mandatoryKey, protectedKey, transactionRuleFor, type Policy } from './policy.js';
import { Budget, decode, headers, type Format } from './formats.js';

export const warnings = ['RAW_LIMIT','LIMIT','PARSE_FAILED','UNSUPPORTED','DENIED','REDACTED','UNVERIFIED','CONFLICT'] as const;
type Warning = typeof warnings[number];
type Scalar = string | boolean | number | null;
export type Fact = { path: string; format: Format; value: Scalar; positions: number[] };
export const credentialKey = (key: string) => mandatoryKey(key) ||
  /session|auth|clientid|accesskey|clientkey|signature|jwt|bearer|passphrase|csrf|xsrf|^sid$/i.test(key.replace(/[^a-z0-9]/gi, ''));
const business = (key: string) => protectedKey(key) || isSensitiveField(key) || /amount|balance|salary|money|reference|mobile|telephone|holder|person|taxid/i.test(key);
export function unsafeText(text: string, secrets: string[]) {
  return secrets.some(secret => secret && text.includes(secret)) || redactText(text, secrets) !== text ||
    /\b(?:bearer|basic)\s|-----BEGIN|\[\w+_\d+\]|\beyJ[\w-]+\.[\w-]+\.|[\r\n\0]/i.test(text);
}
export function permitted(policy: Policy, path: string, value: unknown, secrets: string[]): value is Scalar {
  const rule = transactionRuleFor(policy, path);
  if (rule?.action !== 'allow' || !rule.values.includes(value as Scalar)) return false;
  const parts = path.split('/');
  return !parts.some(k => credentialKey(k) || business(k)) && !unsafeText(String(value), secrets);
}

export class Dispatcher {
  #scope = new ProtectionScope();
  #references = new Map<string, string>();
  #issued = new Set<string>();
  readonly codes = new Set<Warning>();
  readonly counts = { retained: 0, redacted: 0, pseudonymized: 0, dropped: 0, unsupported: 0, failures: 0, limits: 0 };
  #secrets: string[];
  #custom: Set<string>;
  constructor(readonly policy: Policy, readonly budget: Budget, secrets: string[], additional = '') {
    this.#secrets = secrets;
    this.#custom = new Set(additional.split(',').map(key => key.toLowerCase().replace(/[^a-z0-9]/g, '')).filter(Boolean));
  }
  private restricted(key: string) {
    return credentialKey(key) || this.#custom.has(key.toLowerCase().replace(/[^a-z0-9]/g, ''));
  }
  omit(code: Warning) {
    this.codes.add(code);
    this.counts.dropped++;
    if (code === 'REDACTED') this.counts.redacted++;
    if (code === 'PARSE_FAILED') this.counts.failures++;
    if (code === 'UNSUPPORTED') this.counts.unsupported++;
    if (code === 'LIMIT' || code === 'RAW_LIMIT') this.counts.limits++;
  }
  valid(fact: Fact) {
    const parts = fact.path.split('/').slice(1);
    if (parts.some(k => this.restricted(k)) || parts.filter(k => k === '[]').length !== fact.positions.length) return false;
    for (let i = 1; i < parts.length; i++)
      if (transactionRuleFor(this.policy, '/' + parts.slice(0,i).join('/'))?.action !== 'sanitize_nested') return false;
    const rule = transactionRuleFor(this.policy, fact.path);
    return rule?.action === 'pseudonymize' ?
      this.#issued.has(rule.namespace + ':' + fact.value) : permitted(this.policy, fact.path, fact.value, this.#secrets);
  }
  private pseudonym(ns: string, value: unknown) {
    if (typeof value !== 'string' && !(typeof value === 'number' && Number.isSafeInteger(value))) return;
    const text = String(value);
    if (!/^[A-Za-z0-9_.:-]{1,128}$/.test(text) || unsafeText(text, this.#secrets)) return;
    const key = ns + ':' + text;
    const previous = this.#references.get(key);
    if (previous) return previous;
    if (this.#references.size >= this.budget.limits.mappings) throw new RangeError();
    const ref = '[' + ns + '_' + this.#scope.reference(key).slice(6) + ']';
    this.#references.set(key, ref);
    this.#issued.add(ns + ':' + ref);
    return ref;
  }

  collect(data: unknown, path: string, format: Format, facts: Fact[], depth = 0, layer = 0, positions: number[] = []) {
    const budget = this.budget;
    try {
      budget.node(depth);
      const key = path.split('/').at(-1)!;
      if (this.restricted(key)) return this.omit('REDACTED');
      const rule = transactionRuleFor(this.policy, path);
      if (!rule || rule.action === 'exclude') return this.omit('DENIED');
      if (rule.action === 'redact') return this.omit('REDACTED');
      if (typeof data === 'string') {
        budget.text(data);
        if (this.#secrets.includes(data)) return this.omit('REDACTED');
      }
      if (rule.action !== 'sanitize_nested') {
        if (typeof data === 'object' && data !== null) return this.omit('DENIED');
        if (unsafeText(String(data), this.#secrets)) return this.omit('REDACTED');
        if (rule.action === 'allow') {
          if (!permitted(this.policy, path, data, this.#secrets)) return this.omit('DENIED');
          facts.push({ path, format, positions, value: data });
          this.counts.retained++;
        } else {
          const ref = this.pseudonym(rule.namespace, data);
          if (!ref) return this.omit('REDACTED');
          facts.push({ path, format, positions, value: ref });
          this.counts.pseudonymized++;
        }
        return;
      }
      let kind = format;
      if (typeof data === 'string') {
        if (rule.format === 'structure') return this.omit('UNSUPPORTED');
        do {
          if (++layer > budget.limits.layers) throw new RangeError();
          [data, kind] = decode(data as string, rule.format, budget, depth);
          if (typeof data === 'string') {
            budget.text(data);
            if (this.#secrets.includes(data)) return this.omit('REDACTED');
          }
        } while (typeof data === 'string');
      } else if (rule.format === 'xml' || rule.format === 'uri') return this.omit('UNSUPPORTED');
      if (rule.format === 'headers' && kind !== 'headers') {
        data = headers(data, budget);
        kind = 'headers';
      }
      if (!data || typeof data !== 'object') return this.omit('UNSUPPORTED');
      if (Array.isArray(data)) {
        budget.collection(data.length);
        for (const [i, value] of data.entries())
          this.collect(value, path + '/[]', kind, facts, depth + 1, layer, [...positions, i]);
      } else {
        const keys = Object.keys(data);
        budget.collection(keys.length);
        for (const k of keys) {
          if (!/^[#@]?[a-zA-Z][a-zA-Z0-9_.-]{0,63}$/.test(k) || /^(constructor|prototype)$/i.test(k)) {
            this.omit('DENIED'); continue;
          }
          const descriptor = Object.getOwnPropertyDescriptor(data, k);
          if (!descriptor || !('value' in descriptor)) { this.omit('DENIED'); continue; }
          this.collect(descriptor.value, childPath(path, k), kind, facts, depth + 1, layer, positions);
        }
      }
    } catch (error) {
      this.omit(error instanceof RangeError ? 'LIMIT' : error instanceof TypeError ? 'UNSUPPORTED' : 'PARSE_FAILED');
    }
  }
}
