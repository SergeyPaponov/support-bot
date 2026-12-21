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
function unicodeForms(value:string) {
  if (/^[\x00-\x7f]*$/.test(value)) return [value];
  return [...new Set([value,value.normalize('NFC'),value.normalize('NFD'),
    value.normalize('NFKC'),value.normalize('NFKD')])];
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
  readonly discovery = { structured:0, standalone:0, assignment:0, ignored:0 };
  discover(text: string, credentialField=false) {
    this.budget.charge(text.length);
    // A complete scheme/value field is also used in logs without a header name.
    // In free prose a scheme alone is insufficient evidence of a credential.
    let found=false;
    const hasScheme=/\b(?:Bearer|Basic)\s/i.test(text);
    if (hasScheme) {
      const scheme=credentialField ? /\b(?:Bearer|Basic)\s+([a-zA-Z0-9+\/._~=:-]+)/gi :
        /^[ \t]*(?:Bearer|Basic)[ \t]+([a-zA-Z0-9+\/._~=:-]+)[ \t]*\r?$/gim;
      for (const match of text.matchAll(scheme)) {
        this.add(match[1],'credential');
        this.discovery[credentialField?'structured':'standalone']++;
        found=true;
      }
      // Serialized header maps, plain HTTP lines and XML Authorization elements.
      for (const match of text.matchAll(/\b(?:proxy-)?authorization(?:["']?[ \t]*[:=][ \t]*["']?|>)\s*(?:Bearer|Basic)\s+([a-zA-Z0-9+\/._~=:-]+)/gi)) {
        this.add(match[1],'credential');
        this.discovery.assignment++;
        found=true;
      }
    }
    for (const m of text.matchAll(/\b([a-zA-Z][a-zA-Z0-9_.-]{0,63})[ \t]*[:=][ \t]*["']?([^\s,;"']+)/g)) {
      const kind = category(m[1]!);
      if (!kind) continue;
      // For an assignment the secret follows the scheme. Registering the scheme
      // itself would block the static Authorization example in recommendations.
      if (kind==='credential' && /^(?:Bearer|Basic)$/i.test(m[2]!)) {
        const token=/^\s+([a-zA-Z0-9+\/._~=:-]+)/.exec(text.slice(m.index!+m[0].length));
        if (token) {
          if (/^(?:proxy-)?authorization$/i.test(m[1]!)) continue;
          this.add(token[1],kind);
          this.discovery.assignment++;
          found=true;
        }
      }
      this.add(m[2], kind);
    }
    if (hasScheme && !found) this.discovery.ignored++;
  }
  matches(input: unknown, credentialsOnly = false) {
    return this.search(String(input), credentialsOnly, false);
  }
  responseGuard() {
    const copy=new Registry(this.budget);
    for (const [value,kind] of this.#entries) copy.add(value,kind);
    return copy;
  }
  containsProtected(text:string, verifiedStructure=false) {
    return this.search(text, false, verifiedStructure);
  }

  private search(text:string, credentialsOnly:boolean, verifiedStructure:boolean) {
    // Normalize both sides. Keep the original too, including its exact wire encodings.
    const forms = unicodeForms(text);
    const numbers = new Set(forms.flatMap(s=>s.match(/[0-9]+/g) ?? []));
    for (const [value,kind] of this.#entries) {
      const credential = kind==='credential' || kind==='configured';
      if (credentialsOnly && !credential) continue;
      // Only short technical tokens can collide with canonical IDs, enums and status fields.
      // Diagnostic values and response prose are separately checked outside this mode.
      if (verifiedStructure && !credential && /^[A-Za-z0-9]{1,3}$/.test(value)) continue;
      const variants = new Set<string>();
      const originals=unicodeForms(value);
      // Normalizing a Base64 or percent-encoded string cannot recover the width
      // of the underlying characters. Include the reverse fullwidth form before encoding.
      const narrow=value.normalize('NFKC');
      if (/^[!-~]{1,3}$/.test(narrow)) {
        originals.push([...narrow].map(c=>String.fromCharCode(c.charCodeAt(0)+0xfee0)).join(''));
      }
      for (const form of originals) {
        const bytes = Buffer.from(form);
        variants.add(form);
        variants.add(JSON.stringify(form).slice(1,-1));
        variants.add(encodeURIComponent(form));
        variants.add(bytes.toString('base64'));
        variants.add(bytes.toString('base64url'));
        variants.add(bytes.toString('hex'));
      }
      for (const v of variants) {
        // A short business number is distinct from a longer number (e.g. 1 vs 152).
        // Credentials always use substring matching, regardless of length.
        if (!credential && /^[0-9]{1,3}$/.test(value) && /^[0-9]{1,3}$/.test(v)) {
          this.budget.charge(text.length + v.length);
          if (numbers.has(v)) return true;
          continue;
        }
        for (const source of forms) {
          this.budget.charge(source.length + v.length + 1);
          if (source.includes(v)) return true;
        }
      }
    }
    return false;
  }
  clear() { this.#entries.clear(); this.#bytes = 0; }
}
