export const MASKED = '***MASKED***';
const keyName = (key: string) => key.replace(/[^a-z0-9]/gi, '').toLowerCase();
const mandatory = /authorization|cookie|token|password|passwd|secret|apikey|privatekey|session|credential|account|iban|customer|clientid|userid|username|firstname|lastname|fullname|givenname|surname|nationalid|taxid|socialsecurity|email|phone|address|birth|passport|transactionid|globaltransactionid|apiref|apiid|apiname|^pan$|^cvv$|^cvc$|^pin$|^ssn$|^card(?:number|holder|data)?$|paymentcard|creditcard|debitcard|cardnumber|cardholder|routingnumber|sortcode|swift|bic|personalidentifier/i;
export type MaskOptions = { secrets?: string[]; additionalFields?: string[]; onSensitive?: (value: string) => void };
class UnsafePayload extends Error {}
export function isSensitiveField(key: string, additional: string[] = []) {
  return mandatory.test(keyName(key)) || additional.some(k => keyName(k) === keyName(key));
}
export function maskText(text: string, secrets: string[] = [], additionalFields: string[] = []) {
  let safe = text;
  const replaceKnown = (text: string, value: string) => value.length >= 4 ? text.split(value).join(MASKED) :
    text.replace(new RegExp(`(?<![A-Za-z0-9_.:-])${value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![A-Za-z0-9_.:-])`, 'g'), MASKED);
  for (const value of secrets.filter(Boolean).sort((a, b) => b.length - a.length)) {
    safe = replaceKnown(safe, value);
    const encoded = encodeURIComponent(value);
    if (encoded !== value) safe = replaceKnown(safe, encoded);
  }
  safe = safe
    .replace(/https?:\/\/[^\s"'<>]+/gi, raw => {
      try {
        const url = new URL(raw);
        if (url.username || url.password) { url.username = MASKED; url.password = MASKED; }
        for (const [key, value] of url.searchParams) {
          if (isSensitiveField(key, additionalFields)) url.searchParams.set(key, MASKED);
          else if (/^\s*[\[{]/.test(value)) {
            try { url.searchParams.set(key, JSON.stringify(maskValue(JSON.parse(value), { secrets, additionalFields }))); }
            catch { url.searchParams.set(key, MASKED); }
          }
        }
        return url.href;
      } catch { return MASKED; }
    })
    .replace(/-----BEGIN(?: [A-Z]+)* PRIVATE KEY-----[\s\S]*?(?:-----END(?: [A-Z]+)* PRIVATE KEY-----|$)/g, MASKED)
    .replace(/\b(?:Bearer|Basic)\s+[^\s,;"'<>]+/gi, MASKED)
    .replace(/\beyJ[A-Za-z0-9_-]{1,8192}\.[A-Za-z0-9_-]{1,8192}\.[A-Za-z0-9_-]{1,8192}\b/g, MASKED)
    .replace(/\b[A-Z0-9._%+-]{1,64}@[A-Z0-9.-]{1,253}\.[A-Z]{2,63}\b/gi, MASKED)
    .replace(/\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/gi, MASKED)
    .replace(/\b(?:\d[ -]?){13,19}\b/g, MASKED);
  // Scan prefixes first: a nonsensitive enclosing field must not consume an
  // embedded sensitive field. Bounded names/boundaries avoid quadratic scans.
  const fields = /((['"]?)\b([A-Za-z_][A-Za-z0-9_.-]{0,127})\2\s*[=:]\s*)/g;
  let output = '', offset = 0, match: RegExpExecArray | null;
  while ((match = fields.exec(safe))) {
    if (!isSensitiveField(match[3]!, additionalFields)) continue;
    const rest = safe.slice(fields.lastIndex);
    const value = /^(?:"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s,;<>}"'&]+)/.exec(rest);
    if (!value && rest.length) return MASKED; // Unsafe/incomplete quoting: mask all.
    const quote = value && ['"', "'"].includes(value[0][0]!) ? value[0][0] : '';
    output += safe.slice(offset, match.index) + match[1] + quote + MASKED + quote;
    offset = fields.lastIndex + (value?.[0].length ?? 0);
    fields.lastIndex = offset;
  }
  return output + safe.slice(offset);
}
/** Logging-only masking. Does not import or change Pattern-Aware Sanitization.
 * Descriptor inspection never invokes getters/toJSON. Fail closed on unsafe input.
 */
export function maskValue(value: unknown, options: MaskOptions = {}): unknown {
  const secrets = new Set(options.secrets?.filter(Boolean));
  let nodes = 0;
  let inspectedBytes = 0;
  const seen = new Set<object>();
  const parsedStrings = new Map<string, unknown>();
  function children(v: object) {
    if (!Array.isArray(v) && Object.getPrototypeOf(v) !== Object.prototype && Object.getPrototypeOf(v) !== null) throw new UnsafePayload();
    const descriptors = Object.getOwnPropertyDescriptors(v);
    if (Array.isArray(v) && (!descriptors.length || descriptors.length.value > 20000)) throw new UnsafePayload();
    return Object.entries(descriptors).filter(([k, d]) => k !== 'length' && d.enumerable).map(([k, d]) => {
      if (!('value' in d)) throw new UnsafePayload();
      return [k, d.value] as const;
    });
  }
  function budget(depth: number) { if (++nodes > 20000 || depth > 20) throw new UnsafePayload(); }
  function collect(v: unknown, sensitive = false, depth = 0) {
    budget(depth);
    if (typeof v === 'string') {
      inspectedBytes += Buffer.byteLength(v);
      if (inspectedBytes > 2097152) throw new UnsafePayload();
      if (v.length > 524288) throw new UnsafePayload();
      if (sensitive && v) { if (secrets.size >= 512) throw new UnsafePayload(); secrets.add(v); options.onSensitive?.(v); }
      const trim = v.trim();
      if ((trim.startsWith('{') || trim.startsWith('[')) && !sensitive) {
        let parsed: unknown;
        try { parsed = JSON.parse(trim); } catch { throw new UnsafePayload(); }
        parsedStrings.set(v, parsed); collect(parsed, false, depth + 1);
      }
    } else if (v && typeof v === 'object') {
      if (seen.has(v)) throw new UnsafePayload();
      seen.add(v);
      for (const [key, child] of children(v)) collect(child, sensitive || isSensitiveField(key, options.additionalFields), depth + 1);
      seen.delete(v);
    } else if (typeof v === 'bigint' || typeof v === 'function' || typeof v === 'symbol') throw new UnsafePayload();
    else if (sensitive && (typeof v === 'number' || typeof v === 'boolean')) { secrets.add(String(v)); options.onSensitive?.(String(v)); }
  }
  function walk(v: unknown, depth = 0): unknown {
    budget(depth);
    if (typeof v === 'string') {
      if (parsedStrings.has(v)) return JSON.stringify(walk(parsedStrings.get(v), depth + 1));
      return maskText(v, [...secrets], options.additionalFields);
    }
    if (!v || typeof v !== 'object') return typeof v === 'number' && !Number.isFinite(v) ? null : v;
    if (Array.isArray(v)) {
      const out = new Array(Object.getOwnPropertyDescriptor(v, 'length')!.value).fill(null);
      for (const [key, child] of children(v)) if (/^(0|[1-9][0-9]*)$/.test(key)) out[Number(key)] = walk(child, depth + 1);
      return out;
    }
    const out: Record<string, unknown> = Object.create(null);
    for (const [key, child] of children(v)) {
      const safeKey = maskText(key, [...secrets], options.additionalFields);
      out[safeKey] = isSensitiveField(key, options.additionalFields) ? MASKED : walk(child, depth + 1);
    }
    return out;
  }
  try { collect(value); return walk(value); }
  catch { return { omittedReason: 'unsafe-or-uninspectable-payload' }; }
}

export function safeUrl(value: string, secrets: string[] = [], incoming = false, additionalFields: string[] = []) {
  try {
    const url = new URL(value, incoming ? 'http://request.local' : undefined);
    url.username = ''; url.password = ''; url.hash = '';
    let path = url.pathname;
    if (incoming && !/^\/(?:api\/analyze|healthz|readyz)\/?$/i.test(path)) path = '/' + MASKED;
    if (!incoming) path = path.replace(/(\/(?:catalogs|orgs|apis|spaces)\/)[^/]+/gi, '$1' + MASKED);
    for (const [key, v] of url.searchParams) {
      if (isSensitiveField(key, additionalFields)) url.searchParams.set(key, MASKED);
      else if (/^\s*[\[{]/.test(v)) {
        try { url.searchParams.set(key, JSON.stringify(maskValue(JSON.parse(v), { secrets, additionalFields }))); }
        catch { url.searchParams.set(key, MASKED); }
      } else url.searchParams.set(key, maskText(v, secrets, additionalFields));
    }
    return maskText((incoming ? '' : url.origin) + path + url.search, secrets, additionalFields);
  } catch { return MASKED; }
}

function utf8Prefix(value: string, bytes: number) {
  const buffer = Buffer.from(value);
  for (let end = Math.min(bytes, buffer.length); end >= 0; end--) {
    try { return new TextDecoder('utf-8', { fatal: true }).decode(buffer.subarray(0, end)); } catch { /* at most 3 incomplete UTF-8 bytes */ }
  }
  return '';
}
export function boundedBody(value: unknown, limit: number, options: MaskOptions = {}) {
  const masked = maskValue(value, options);
  const serialized = JSON.stringify(masked ?? null);
  const originalBytes = Buffer.byteLength(serialized);
  if (originalBytes <= limit) return { body: masked, originalBytes, loggedBytes: originalBytes, truncated: false };
  if (limit < 2) return { bodyOmittedReason: 'body-limit', originalBytes, loggedBytes: 0, truncated: true };
  let low = 0, high = Math.min(limit, originalBytes), preview = '';
  while (low <= high) {
    const mid = Math.floor((low + high) / 2), candidate = utf8Prefix(serialized, mid);
    if (Buffer.byteLength(JSON.stringify(candidate)) <= limit) { preview = candidate; low = mid + 1; } else high = mid - 1;
  }
  return { body: preview, originalBytes, loggedBytes: Buffer.byteLength(JSON.stringify(preview)), truncated: true };
}
