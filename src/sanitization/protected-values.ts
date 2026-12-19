import { technicalField } from '../credentials.js';
import { isSensitiveField } from '../observability/masking.js';
import { mandatoryKey, protectedKey } from './policy.js';
import type { Budget } from './formats.js';

export type Category = 'configured' | 'credential' | 'identifier' | 'personal' | 'financial';
export function category(key: string): Category | undefined {
  if (technicalField(key)) return;
  if (mandatoryKey(key)) return 'credential';
  if (/amount|balance|salary|money|price|payment/i.test(key)) return 'financial';
  if (/name|mail|phone|address|person|birth|mobile|passport/i.test(key)) return 'personal';
  if (protectedKey(key) || isSensitiveField(key) || /reference|holder|taxid/i.test(key)) return 'identifier';
}
export class Registry {
  #entries = new Map<string, Category>();
  #bytes = 0;
  constructor(private readonly budget: Budget) {}
  add(input: unknown, kind: Category) {
    if (typeof input !== 'string' && typeof input !== 'number') return;
    const text = String(input).trim();
    if (!text) return;
    this.budget.charge(text.length);
    const previous = this.#entries.get(text);
    if (previous) {
      if (kind === 'configured' || (kind === 'credential' && previous !== 'configured')) this.#entries.set(text, kind);
      return;
    }
    const size = Buffer.byteLength(text);
    const { registryEntries, registryBytes, valueBytes } = this.budget.limits;
    if (size > valueBytes || this.#entries.size >= registryEntries || (this.#bytes += size) > registryBytes)
      this.budget.stop();
    this.#entries.set(text, kind);
  }
  discover(text: string) {
    this.budget.charge(text.length);
    for (const m of text.matchAll(/\b(?:Bearer|Basic)\s+([a-zA-Z0-9+\/._=:-]+)/gi))
      this.add(m[1], 'credential');
    for (const m of text.matchAll(/\b([a-zA-Z][a-zA-Z0-9_.-]{0,63})[ \t]*[:=][ \t]*["']?([^\s,;"']+)/g)) {
      const kind = category(m[1]!);
      if (kind) this.add(m[2], kind);
    }
  }
  matches(input: unknown, credentialsOnly = false) {
    const text = String(input);
    const tokens = new Set(text.split(/[^a-zA-Z0-9]+/));
    for (const [value, kind] of this.#entries) {
      this.budget.charge(text.length + value.length + 1);
      if (credentialsOnly && kind !== 'credential' && kind !== 'configured') continue;
      if (text === value || (value.length >= 4 ? text.includes(value) : tokens.has(value))) return true;
    }
    return false;
  }
  responseGuard() {
    const copy=new Registry(this.budget);
    for (const [value,kind] of this.#entries) copy.add(value,kind);
    return copy;
  }
  containsProtected(text:string, verifiedStructure=false) {
    const tokens = new Set(text.split(/[^a-zA-Z0-9]+/));
    for (const [value,kind] of this.#entries) {
      // Only the canonical, schema-checked technical projection can use this mode.
      // User-derived slots are always checked separately with full matching.
      if (verifiedStructure && value.length<4 && kind!=='configured' && kind!=='credential') continue;
      const bytes = Buffer.from(value);
      const variants = new Set([value, JSON.stringify(value).slice(1,-1), encodeURIComponent(value),
        bytes.toString('base64'), bytes.toString('base64url'), bytes.toString('hex')]);
      for (const v of variants) {
        this.budget.charge(text.length + v.length);
        if (kind === 'configured' || v.length >= 4 ? text.includes(v) : tokens.has(v)) return true;
      }
    }
    return false;
  }
  clear() { this.#entries.clear(); this.#bytes = 0; }
}
