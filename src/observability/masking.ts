import { credentialField } from '../credentials.js';
import { isIP } from 'node:net';
import { ERROR_DIAGNOSTICS, errorProperties, hasPrivateHttpBody, isErrorValue, omission, withoutPrivateBodyText } from './errors.js';

export const MASKED = '***MASKED***';
const keyName = (key: string) => key.replace(/[_\-\s]/g, '').toLowerCase();
// Exact aliases: token_type and authorization_status do not match token/authorization.
const sensitive = new Set([
  'token', 'accessToken', 'refreshToken', 'idToken', 'authorization', 'proxyAuthorization',
  'user', 'username', 'password', 'passwd', 'passwordHash', 'secret', 'clientSecret', 'clientId', 'apiKey', 'apiSecret', 'secretKey', 'privateKey',
  'authToken', 'xApiKey', 'xAuthToken', 'xAccessToken', 'csrfToken', 'xsrfToken', 'xCsrfToken', 'xXsrfToken',
  'cookie', 'cookies', 'setCookie', 'session', 'sessionId', 'sessionToken', 'credential', 'credentials',
  'apiToken', 'apicToken', 'bearerToken', 'serverApiKey', 'llmApiKey', 'apicTokenUsername',
  'apicTokenPassword', 'apicTokenRealm', 'apicTokenClientId', 'apicTokenClientSecret',
  'account', 'accountNumber', 'accountNo', 'accountId', 'accountName', 'bankAccount', 'bankAccountNumber', 'iban',
  'customer', 'customerId', 'customerNumber', 'customerName', 'customerData', 'customerDetails', 'userId',
  'firstName', 'lastName', 'fullName', 'givenName', 'surname', 'nationalId', 'taxId', 'socialSecurity', 'socialSecurityNumber',
  'email', 'emailAddress', 'phone', 'phoneNumber', 'mobileNumber', 'telephone', 'address', 'postalAddress',
  'mailingAddress', 'billingAddress', 'addressLine1', 'addressLine2', 'birth', 'birthDate', 'dateOfBirth', 'birthday',
  'passport', 'passportNumber', 'transactionId', 'globalTransactionId', 'personalIdentifier',
  'pan', 'cvv', 'cvc', 'pin', 'ssn', 'card', 'cardNumber', 'cardHolder', 'cardHolderName', 'cardData',
  'paymentCard', 'paymentCardNumber', 'creditCard', 'creditCardNumber', 'debitCard', 'debitCardNumber',
  'routingNumber', 'sortCode', 'swift', 'swiftCode', 'bic', 'bicCode',
].map(keyName));
const locationFields = new Set(['url', 'uri', 'hostname', 'host', 'protocol', 'port', 'path', 'pathname'].map(keyName));
const diagnosticFields = new Set(['tokenType', 'tokenCount', 'maxTokens', 'expiresIn', 'authorizationStatus',
  'errorCode', 'code', 'name', 'errorName', 'module', 'functionName', 'operation', 'interface', 'outcome',
  'method', 'status', 'statusCode', 'contentType', 'syscall'].map(keyName));
const bodyFields = new Set(['body', 'rawBody', 'requestBody', 'responseBody', 'data', 'payload'].map(keyName));
const requestFields = new Set(['request', 'config', 'requestOptions', 'requestInit', 'options'].map(keyName));
export type MaskOptions = { secrets?: string[]; additionalFields?: string[]; includeStack?: boolean; urlDepth?: number; personalText?: boolean };
export function isSensitiveField(key: string, additional: string[] = []) {
  const name = keyName(key);
  return credentialField(key) || sensitive.has(name) || additional.some(field => keyName(field) === name);
}
const decode = (value: string) => { try { return decodeURIComponent(value.replaceAll('+', ' ')); } catch { return value; } };
const fullUrl = /^(?:[a-z][a-z0-9+.-]*:)?\/\//i;

/** Preserve raw URL spelling; rewrite only userinfo and explicitly sensitive values. */
function maskUrl(value: string, options: MaskOptions): string {
  const depth = options.urlDepth ?? 0;
  const params = (query: string) => query.split('&').map(part => {
    const equal = part.indexOf('=');
    if (equal < 0) return part;
    const key = decode(part.slice(0, equal)), raw = part.slice(equal + 1);
    if (isSensitiveField(key, options.additionalFields)) return part.slice(0, equal + 1) + MASKED;
    const decoded = decode(raw);
    let changed = decoded;
    if (/^\s*[\[{]/.test(decoded)) {
      if (depth >= 8) changed = '[omitted:url-inspection-depth]';
      else {
        try { changed = JSON.stringify(maskValue(JSON.parse(decoded), { ...options, urlDepth: depth + 1 })); }
        catch { changed = redactText(decoded, { ...options, secrets: [] }); }
      }
      try { if (JSON.stringify(JSON.parse(decoded)) === changed) changed = decoded; } catch {}
    } else if (fullUrl.test(decoded) && depth < 8) changed = maskUrl(decoded, { ...options, urlDepth: depth + 1 });
    return changed === decoded ? part : part.slice(0, equal + 1) + encodeURIComponent(changed);
  }).join('&');
  const hash = value.indexOf('#'), main = hash < 0 ? value : value.slice(0, hash), fragment = hash < 0 ? '' : value.slice(hash + 1);
  const question = main.indexOf('?');
  let base = question < 0 ? main : main.slice(0, question);
  base = base.replace(/^((?:[a-z][a-z0-9+.-]*:)?\/\/)([^/?#]*)/i, (_all, scheme: string, authority: string) => {
    const at = authority.lastIndexOf('@');
    if (at < 0) return scheme + authority;
    const userInfo = authority.slice(0, at), colon = userInfo.indexOf(':');
    const masked = colon < 0 ? MASKED : (colon ? MASKED : '') + ':' + MASKED;
    return scheme + masked + authority.slice(at);
  });
  let suffix = '';
  if (hash >= 0) {
    const question = fragment.indexOf('?');
    suffix = '#' + (question < 0 ? params(fragment) : fragment.slice(0, question + 1) + params(fragment.slice(question + 1)));
  }
  return base + (question < 0 ? '' : '?' + params(main.slice(question + 1))) + suffix;
}
export function safeUrl(value: string, secrets: string[] = [], _incoming = false, additionalFields: string[] = []) {
  return maskUrl(value, { secrets, additionalFields });
}

function redactContainers(text: string, options: MaskOptions): string {
  const tags = /<([A-Za-z_][A-Za-z0-9_.:-]{0,127})(?:\s[^<>]*)?>/g;
  let result = '', offset = 0, match: RegExpExecArray | null;
  while ((match = tags.exec(text))) {
    if (match[0].endsWith('/>')) continue;
    if (!isSensitiveField(match[1]!.split(':').at(-1)!, options.additionalFields)) continue;
    const name = match[1]!.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const closing = new RegExp(`<(/?)${name}(?:\\s[^<>]*)?>`, 'gi'); closing.lastIndex = tags.lastIndex;
    let depth = 1, token: RegExpExecArray | null, end = text.length, closingText = '';
    while ((token = closing.exec(text))) {
      depth += token[1] ? -1 : token[0].endsWith('/>') ? 0 : 1;
      if (!depth) { end = closing.lastIndex; closingText = token[0]; break; }
    }
    result += text.slice(offset, tags.lastIndex) + MASKED + closingText;
    offset = end; tags.lastIndex = end;
  }
  text = result + text.slice(offset); result = ''; offset = 0;
  const blocks = /^(\s*(['"]?)([A-Za-z_][A-Za-z0-9_-]{0,127})\2\s*:\s*)[|>][+\-\d]*[^\r\n]*\r?\n/gm;
  while ((match = blocks.exec(text))) {
    if (!isSensitiveField(match[3]!, options.additionalFields)) continue;
    const indent = /^[ \t]*/.exec(match[0])![0].length;
    let end = blocks.lastIndex;
    for (const line of text.slice(end).matchAll(/[^\n]*(?:\n|$)/g)) {
      if (!line[0] || (line[0].trim() && /^[ \t]*/.exec(line[0])![0].length <= indent)) break;
      end += line[0].length;
    }
    result += text.slice(offset, match.index) + match[1] + MASKED + '\n';
    offset = end; blocks.lastIndex = end;
  }
  return result + text.slice(offset);
}
function redactText(text: string, options: MaskOptions): string {
  let safe = text;
  for (const secret of (options.secrets ?? []).filter(Boolean).sort((a, b) => b.length - a.length)) {
    let encoded = secret; try { encoded = encodeURIComponent(secret); } catch { /* keep exact literal matching */ }
    for (const representation of new Set([secret, encoded])) {
      const escaped = representation.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      safe = safe.replace(new RegExp(`(?<![A-Za-z0-9_.:-])${escaped}(?![A-Za-z0-9_.:-])`, 'g'), MASKED);
    }
  }
  safe = safe
    .replace(/-----BEGIN(?: [A-Z]+)* PRIVATE KEY-----[\s\S]*?(?:-----END(?: [A-Z]+)* PRIVATE KEY-----|$)/g, MASKED)
    .replace(/\b(Bearer|Basic)(\s+)([A-Za-z0-9._~+\/-]+={0,2})(?=$|[\s,;"'<>)}\]])/gi,
      (whole, scheme: string, spacing: string, credential: string, offset: number) => {
        if (/(?:token[_-]?type|tokenType)\s*[=:]\s*['"]?$/i.test(safe.slice(Math.max(0, offset - 140), offset))) return whole;
        if (/^Basic$/i.test(scheme) && !Buffer.from(credential, 'base64').toString('utf8').includes(':')) return whole;
        return scheme + spacing + MASKED;
      });
  if (options.personalText !== false) safe = safe
    .replace(/\b[A-Z0-9._%+-]{1,64}@[A-Z0-9.-]{1,253}\.[A-Z]{2,63}\b/gi, MASKED)
    .replace(/\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/gi, MASKED);
  const fields = /((['"]?)\b([A-Za-z_][A-Za-z0-9_-]{0,127})\2\s*[=:]\s*)/g;
  let result = '', offset = 0, match: RegExpExecArray | null;
  while ((match = fields.exec(safe))) {
    if (!isSensitiveField(match[3]!, options.additionalFields)) continue;
    const rest = safe.slice(fields.lastIndex);
    const name = keyName(match[3]!);
    const value = (['authorization', 'proxyauthorization'].includes(name) ? /^(?:Bearer|Basic)\s+[^\s,;<>"']+/i.exec(rest) : null) ??
      (['cookie', 'setcookie'].includes(name) && !/^["']/.test(rest) ? /^[^\r\n<>]+/.exec(rest) : null) ??
      (/^(?:pan|cardnumber|creditcardnumber|debitcardnumber|accountnumber)$/.test(name) ? /^(?:\d[ -]?){4,34}/.exec(rest) : null) ??
      /^(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;<>}"'&]+)/.exec(rest);
    const length = value ? (/^(?:pan|cardnumber|creditcardnumber|debitcardnumber|accountnumber)$/.test(name) && /^\d/.test(value[0]) ? value[0].trimEnd().length : value[0].length) :
      (rest.search(/[\r\n]/) < 0 ? rest.length : rest.search(/[\r\n]/));
    const quote = value && ['"', "'"].includes(value[0][0]!) ? value[0][0] : '';
    result += safe.slice(offset, match.index) + match[1] + quote + MASKED + quote;
    offset = fields.lastIndex + length; fields.lastIndex = offset;
  }
  return result + safe.slice(offset);
}
function maskString(text: string, options: MaskOptions): string {
  text = redactContainers(text, options);
  const urls = /(?:[a-z][a-z0-9+.-]{0,31}:)?\/\/[^\s<>"'`]+/gi;
  let result = '', offset = 0, match: RegExpExecArray | null;
  while ((match = urls.exec(text))) {
    let raw = match[0];
    let parentheses = (raw.match(/\)/g)?.length ?? 0) - (raw.match(/\(/g)?.length ?? 0);
    let brackets = (raw.match(/\]/g)?.length ?? 0) - (raw.match(/\[/g)?.length ?? 0), end = raw.length;
    while ((raw[end - 1] === ')' && parentheses > 0) || (raw[end - 1] === ']' && brackets > 0)) {
      if (raw[--end] === ')') parentheses--; else brackets--;
    }
    const suffix = raw.slice(end); raw = raw.slice(0, end);
    const prefix = text.slice(offset, match.index);
    const assignment = /((['"]?)\b([A-Za-z_][A-Za-z0-9_-]{0,127})\2\s*[=:]\s*['"]?)$/.exec(prefix);
    if (assignment && isSensitiveField(assignment[3]!, options.additionalFields)) {
      result += redactText(prefix.slice(0, assignment.index), options) + assignment[1] + MASKED + suffix;
    } else result += redactText(prefix, options) + maskUrl(raw, options) + suffix;
    offset = urls.lastIndex;
  }
  return result + redactText(text.slice(offset), options);
}
export function maskText(text: string, secrets: string[] = [], additionalFields: string[] = []) {
  return maskString(text, { secrets, additionalFields });
}

/** Clone only; omit unsafe branches locally rather than discarding their siblings. */
export function maskValue(value: unknown, options: MaskOptions = {}): unknown {
  let nodes = 0, inspectedBytes = 0;
  const ancestors = new Set<object>();
  function walk(v: unknown, depth = 0, key = '', privateBody = false, errorContext = false, requestContext = false): unknown {
    if (isSensitiveField(key, options.additionalFields)) return MASKED;
    if (++nodes > 20000 || depth > 20) return omission('inspection-budget');
    if (privateBody && bodyFields.has(keyName(key))) return omission('authentication-body');
    requestContext ||= errorContext && requestFields.has(keyName(key));
    if (errorContext && ((requestContext && bodyFields.has(keyName(key))) || ['requestbody', 'rawrequestbody'].includes(keyName(key)))) return omission('request-body');
    if (typeof v === 'string') {
      if (locationFields.has(keyName(key)) || fullUrl.test(v)) return maskUrl(v, options);
      inspectedBytes += Buffer.byteLength(v);
      if (v.length > 524288 || inspectedBytes > 2097152) return omission('string-inspection-budget');
      const text = privateBody ? withoutPrivateBodyText(v) : v;
      if (/^\s*[\[{]/.test(text)) {
        try {
          const parsed = JSON.parse(text), masked = walk(parsed, depth + 1, '', privateBody, errorContext, requestContext);
          return JSON.stringify(parsed) === JSON.stringify(masked) ? text : JSON.stringify(masked);
        } catch { /* retain diagnostic text */ }
      }
      return maskString(text, diagnosticFields.has(keyName(key)) ? { ...options, secrets: [], personalText: false } : options);
    }
    if (v === null || typeof v === 'boolean') return v;
    if (typeof v === 'number') return Number.isFinite(v) ? v : omission('non-finite-number');
    if (!v || typeof v !== 'object') return omission('unsupported-value');
    if (ancestors.has(v)) return omission('circular-reference');
    try {
      privateBody ||= hasPrivateHttpBody(v);
      errorContext ||= isErrorValue(v) || Object.getOwnPropertyDescriptor(v, ERROR_DIAGNOSTICS)?.value === true;
      if (v instanceof URL) return maskUrl(Object.getOwnPropertyDescriptor(URL.prototype, 'href')!.get!.call(v), options);
      if (v instanceof Date) return Date.prototype.toISOString.call(v);
      if (ArrayBuffer.isView(v) || v instanceof ArrayBuffer) return omission('binary-content');
      const source = isErrorValue(v) ? errorProperties(v, options.includeStack !== false) : v;
      if (!Array.isArray(source) && Object.getPrototypeOf(source) !== Object.prototype && Object.getPrototypeOf(source) !== null) return omission('unsupported-object');
      const descriptors = Object.getOwnPropertyDescriptors(source);
      const transportProperties = errorContext && (isErrorValue(v) || typeof descriptors.syscall?.value === 'string' || typeof descriptors.errno?.value === 'number');
      if (Array.isArray(source) && descriptors.length!.value > 20000) return omission('array-inspection-budget');
      ancestors.add(v);
      const out: Record<string, unknown> | unknown[] = Array.isArray(source) ? new Array(descriptors.length!.value) : Object.create(null);
      for (const [name, descriptor] of Object.entries(descriptors)) {
        if ((Array.isArray(source) && name === 'length') || (!descriptor.enumerable && !isErrorValue(v))) continue;
        (out as Record<string, unknown>)[name] = transportProperties && keyName(name) === 'address' && typeof descriptor.value === 'string' && isIP(descriptor.value) ? descriptor.value : !('value' in descriptor) ?
          (isSensitiveField(name, options.additionalFields) ? MASKED : omission('unsafe-accessor')) :
          walk(descriptor.value, depth + 1, name, privateBody, errorContext, requestContext);
      }
      return out;
    } catch { return omission('uninspectable-content'); }
    finally { ancestors.delete(v); }
  }
  return walk(value);
}

function utf8Prefix(value: string, bytes: number) {
  const buffer = Buffer.from(value);
  for (let end = Math.min(bytes, buffer.length); end >= 0; end--) {
    try { return new TextDecoder('utf-8', { fatal: true }).decode(buffer.subarray(0, end)); } catch { /* incomplete UTF-8 */ }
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
