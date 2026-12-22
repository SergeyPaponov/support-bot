import { isNativeError } from 'node:util/types';

export const PRIVATE_HTTP_BODY = Symbol('private-http-body');
export const ERROR_DIAGNOSTICS = Symbol('error-diagnostics');
const privateErrors = new WeakSet<object>();
const stackGetter = Object.getOwnPropertyDescriptor(new Error(), 'stack')?.get;
const domGetters = Object.fromEntries(['name', 'message', 'code'].map(key =>
  [key, Object.getOwnPropertyDescriptor(DOMException.prototype, key)?.get]));
export const omission = (reason: string) => ({ omittedReason: reason });
export function markPrivateHttpError(error: unknown) {
  if (error && typeof error === 'object') privateErrors.add(error);
}
export function hasPrivateHttpBody(value: object) {
  if (privateErrors.has(value)) return true;
  try { return Object.getOwnPropertyDescriptor(value, PRIVATE_HTTP_BODY)?.value === true; } catch { return false; }
}
export const isErrorValue = (value: unknown): value is Error => isNativeError(value) || value instanceof DOMException;

/** Read data descriptors and native Error/DOMException accessors only. */
function property(value: object, key: string): { present: boolean; value?: unknown } {
  let current: object | null = value;
  for (let depth = 0; current && depth < 10; depth++, current = Object.getPrototypeOf(current)) {
    const descriptor = Object.getOwnPropertyDescriptor(current, key);
    if (!descriptor) continue;
    if ('value' in descriptor) return { present: true, value: descriptor.value };
    const trusted = key === 'stack' ? stackGetter : domGetters[key];
    if (descriptor.get && descriptor.get === trusted) {
      try { return { present: true, value: descriptor.get.call(value) }; } catch { /* omit only this accessor */ }
    }
    return { present: true, value: omission('unsafe-accessor') };
  }
  return { present: false };
}
export function errorProperties(error: unknown, includeStack = true): Record<string, unknown> {
  if (!error || typeof error !== 'object') return { message: error };
  const result: Record<string, unknown> = Object.create(null);
  try {
    for (const key of new Set(['name', 'message', 'code', 'cause', 'errors', ...Object.getOwnPropertyNames(error)])) {
      if (key === 'stack' && !includeStack) continue;
      const field = property(error, key);
      if (field.present && field.value !== undefined) result[key] = field.value;
    }
  } catch { result.omittedReason = 'uninspectable-error'; }
  if (hasPrivateHttpBody(error)) Object.defineProperty(result, PRIVATE_HTTP_BODY, { value: true });
  return result;
}
export function diagnosticErrorCode(error: unknown): unknown {
  const seen = new Set<object>();
  for (let depth = 0; error && typeof error === 'object' && depth < 20; depth++) {
    if (seen.has(error)) break;
    seen.add(error);
    try {
      const code = property(error, 'code');
      if (code.present && code.value !== undefined && code.value !== null) return code.value;
      const cause = property(error, 'cause');
      if (!cause.present) break;
      error = cause.value;
    } catch { break; }
  }
  return null;
}

/** Authentication bodies remain excluded even when an HTTP exception carries them. */
export function withoutPrivateBodyText(text: string) {
  let result = '', offset = 0;
  for (let start = 0; start < text.length; start++) {
    if (text[start] !== '{' && text[start] !== '[') continue;
    if (text[start] === '[' && !/^\[\s*(?:["'{\d\[\]]|true|false|null)/.test(text.slice(start, start + 20))) continue;
    let depth = 0, quote = '', escaped = false, end = text.length;
    for (let i = start; i < text.length; i++) {
      const char = text[i]!;
      if (quote) {
        if (escaped) escaped = false;
        else if (char === '\\') escaped = true;
        else if (char === quote) quote = '';
      } else if (char === '"' || char === "'") quote = char;
      else if (char === '{' || char === '[') depth++;
      else if ((char === '}' || char === ']') && --depth === 0) { end = i + 1; break; }
      else if (char === '\n' && /^\s+at\s/.test(text.slice(i + 1, i + 40))) { end = i; break; }
    }
    result += text.slice(offset, start) + '[omitted:authentication-body]';
    offset = end; start = end - 1;
  }
  return (result + text.slice(offset)).replace(/\b(?:request[_-]?body|response[_-]?body|body|payload|data)\s*[:=]\s*(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\r\n;,]+)/gi,
    match => match.slice(0, match.search(/[:=]/) + 1) + ' [omitted:authentication-body]');
}

// Private transports may discard the original error. Only fixed platform
// codes can cross that boundary, never arbitrary messages or error objects.
const networkCodes = new Set([
  'ETIMEDOUT','UND_ERR_CONNECT_TIMEOUT','UND_ERR_HEADERS_TIMEOUT','UND_ERR_BODY_TIMEOUT','ABORT_ERR',
  'ENOTFOUND','EAI_AGAIN','ECONNRESET','ECONNREFUSED','EPIPE','ENETUNREACH','EHOSTUNREACH',
  'CERT_HAS_EXPIRED','CERT_NOT_YET_VALID','ERR_TLS_CERT_ALTNAME_INVALID','ERR_TLS_HANDSHAKE_TIMEOUT',
  'DEPTH_ZERO_SELF_SIGNED_CERT','SELF_SIGNED_CERT_IN_CHAIN','UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
  'UNABLE_TO_GET_ISSUER_CERT','UNABLE_TO_VERIFY_LEAF_SIGNATURE','ERR_SSL_CERTIFICATE_VERIFY_FAILED',
  'ERR_SSL_WRONG_VERSION_NUMBER','ERR_SSL_SSLV3_ALERT_HANDSHAKE_FAILURE','ERR_TLS_CERT_SIGNATURE_ALGORITHM_UNSUPPORTED',
  'UPSTREAM_HTTP_ERROR','UPSTREAM_EMPTY','UPSTREAM_TOO_LARGE','LLM_RESPONSE_TOO_LARGE',
]);
export function upstreamCause(error: unknown) {
  const code = diagnosticErrorCode(error);
  if (typeof code === 'string' && networkCodes.has(code)) return code;
  try {
    const name = error && typeof error === 'object' && property(error, 'name').value;
    if (name === 'TimeoutError') return 'ETIMEDOUT';
    if (name === 'AbortError') return 'ABORT_ERR';
  } catch { /* opaque error */ }
  return undefined;
}
