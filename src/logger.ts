import pino from 'pino';
import { randomUUID } from 'node:crypto';
import { writeSync } from 'node:fs';
import { performance } from 'node:perf_hooks';
import { ZodError } from 'zod';
import { ServiceError } from './contracts.js';
import { readLoggingConfig, type LoggingConfig } from './observability/config.js';
import { getLogContext } from './observability/context.js';
import { boundedBody, maskValue, safeUrl } from './observability/masking.js';
import { diagnosticErrorCode, ERROR_DIAGNOSTICS, errorProperties, hasPrivateHttpBody, omission, PRIVATE_HTTP_BODY } from './observability/errors.js';
import { BoundedLogTransport, type RotatingFileWriter } from './observability/transport.js';

const lifecycleEvents = ['startup', 'ready', 'startup_failed', 'shutdown_started', 'shutdown_completed', 'shutdown_timeout', 'analysis_completed', 'analysis_failed'];
const events = new Set([...lifecycleEvents, 'FUNCTION_ENTER', 'FUNCTION_EXIT', 'FUNCTION_ERROR', 'HTTP_REQUEST_IN', 'HTTP_RESPONSE_OUT',
  'HTTP_REQUEST_ERROR', 'HTTP_REQUEST_ABORTED', 'HTTP_REQUEST_OUT', 'HTTP_RESPONSE_IN', 'HTTP_UPSTREAM_ERROR',
  'HTTP_RESPONSE_BODY_IN', 'HTTP_RESPONSE_BODY_OUT', 'HTTP_BODY_TRUNCATED', 'HTTP_BODY_OMITTED', 'LLM_RESPONSE_LIMIT', 'APPLICATION_FATAL', 'DIAGNOSTIC',
  'LLM_REQUEST_STARTED', 'LLM_REQUEST_COMPLETED', 'LLM_REQUEST_FAILED', 'LLM_REQUEST_BLOCKED',
  'LLM_GATE_DECISION', 'SANITIZATION_STARTED', 'SANITIZATION_FINISHED', 'TRANSACTION_NORMALIZED', 'SPLUNK_TLS_VERIFICATION_DISABLED', 'SPLUNK_SEARCH_STARTED', 'SPLUNK_SEARCH_COMPLETED', 'SPLUNK_SEARCH_FAILED',
  'APIC_TOKEN_CACHE_HIT', 'APIC_TOKEN_CACHE_MISS', 'APIC_TOKEN_REFRESH_REQUIRED', 'APIC_TOKEN_REQUEST_STARTED',
  'APIC_TOKEN_REQUEST_SUCCEEDED', 'APIC_TOKEN_REQUEST_FAILED', 'APIC_TOKEN_REFRESH_WAIT', 'APIC_TOKEN_INVALIDATED',
  'APIC_AUTH_RETRY_STARTED', 'APIC_AUTH_RETRY_FAILED']);
const codes = new Set(['STARTUP_FAILED', 'SHUTDOWN_TIMEOUT', 'INTERNAL_ERROR', 'INVALID_INPUT', 'INVALID_BODY', 'NOT_FOUND',
  'UNAUTHORIZED', 'ORIGIN_FORBIDDEN', 'NOT_READY', 'DRAINING', 'BUSY', 'NO_LOGS', 'TRANSACTION_NOT_FOUND',
  'API_IDENTITY_AMBIGUOUS', 'API_IDENTITY_UNRESOLVED', 'API_SCOPE_MISMATCH', 'API_RESOLUTION_CONFIG_ERROR', 'API_SPEC_IDENTITY_MISMATCH',
  'CONTEXT_TOO_LARGE', 'INVALID_LLM_EVIDENCE', 'INVALID_LLM_RESPONSE', 'INVALID_SPEC', 'LOG_LIMIT_EXCEEDED', 'LLM_RESPONSE_TOO_LARGE',
  'APIC_EVENT_SCOPE_MISMATCH', 'APIC_INCOMPLETE_RESULTS', 'APIC_RESULTS_CHANGED', 'APIC_AUTHENTICATION_FAILED', 'SPLUNK_SEARCH_ERROR',
  'SPLUNK_UNAUTHORIZED', 'SPLUNK_FORBIDDEN', 'SPLUNK_RATE_LIMITED', 'SPLUNK_SERVER_ERROR', 'SPLUNK_HTTP_ERROR',
  'SPLUNK_TIMEOUT', 'SPLUNK_TLS', 'SPLUNK_CONNECTION', 'SPLUNK_INVALID_JSON', 'SPLUNK_INVALID_RESPONSE',
  'LLM_RELEASE_PENDING', 'ANALYTICS_UNAVAILABLE', 'SWAGGER_UNAVAILABLE', 'CHAIN_INCOMPLETE', 'ANALYSIS_FAILED', 'INTERNAL_ANALYSIS_BLOCKED', 'SPLUNK_INCOMPLETE', 'SPLUNK_CONFIG',
  'UPSTREAM_EMPTY', 'UPSTREAM_HTTP_ERROR', 'UPSTREAM_INVALID_RESPONSE', 'UPSTREAM_TOO_LARGE', 'UPSTREAM_UNAVAILABLE',
  'ETIMEDOUT', 'ECONNREFUSED', 'ECONNRESET', 'ENOTFOUND', 'ABORT_ERR', 'CERT_HAS_EXPIRED', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'DEPTH_ZERO_SELF_SIGNED_CERT', 'SELF_SIGNED_CERT_IN_CHAIN', 'ERR_TLS_CERT_ALTNAME_INVALID', 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
  'CERT_NOT_YET_VALID', 'UNABLE_TO_GET_ISSUER_CERT', 'ERR_SSL_CERTIFICATE_VERIFY_FAILED']);
export type LogLevel = 'trace' | 'debug' | 'info' | 'warn' | 'error' | 'fatal';
type Outcome = 'started' | 'success' | 'failure' | 'timeout';
const allowedCode = (code: unknown) => typeof code === 'string' && codes.has(code) ? code : 'INTERNAL_ERROR';
export function safeErrorCode(error: unknown): string {
  if (error instanceof ZodError) return 'INVALID_INPUT';
  if (error instanceof ServiceError) return allowedCode(error.code);
  try {
    const e = error as { code?: unknown; name?: unknown; cause?: { code?: unknown } } | null;
    if (e?.name === 'TimeoutError') return 'ETIMEDOUT';
    if (e?.name === 'AbortError') return 'ABORT_ERR';
    return allowedCode(e?.code ?? e?.cause?.code);
  } catch { return 'INTERNAL_ERROR'; }
}
export type Logger = ReturnType<typeof createLogger>;
export type PreparedBody = { body?: unknown; originalBytes?: number; loggedBytes?: number; truncated?: boolean; bodyOmittedReason?: string };

export function createLogger(options: {
  config?: Partial<LoggingConfig>; knownSecrets?: string[];
  stdout?: (line: string) => void | Promise<void>; stderr?: (line: string) => void;
  now?: () => number; timestamp?: () => Date; fileWriter?: RotatingFileWriter;
} = {}) {
  const config = readLoggingConfig(options.config);
  const now = options.now ?? (() => performance.now());
  const additionalFields = config.LOG_ADDITIONAL_SENSITIVE_FIELDS.split(',').map(s => s.trim()).filter(Boolean);
  const fallback = (code: string) => {
    const line = JSON.stringify({ timestamp: new Date().toISOString(), level: 'warn', event: 'LOGGER_TRANSPORT_FAILURE', errorCode: code }) + '\n';
    try { if (options.stderr) options.stderr(line); else writeSync(2, line); } catch { /* Non-recursive last resort. */ }
  };
  const stdoutError = () => fallback('STDOUT_WRITE_FAILED');
  if (!options.stdout) process.stdout.on('error', stdoutError);
  const stdout = options.stdout ?? ((line: string) => new Promise<void>((resolve, reject) => {
    process.stdout.write(line, error => error ? reject(error) : resolve());
  }));
  const transport = new BoundedLogTransport(config, stdout, fallback, options.fileWriter);
  const core = pino({ level: config.LOG_LEVEL, base: null, timestamp: false, formatters: { level: label => ({ level: label }) } }, transport);
  const prepared = new WeakSet<object>();
  let closing: Promise<void> | undefined;
  const secrets = () => [...new Set([...(options.knownSecrets ?? []), ...(getLogContext()?.secrets ?? [])])];
  function errorDetails(error: unknown) {
    const properties = errorProperties(error, config.LOG_INCLUDE_STACK);
    const errorCode = diagnosticErrorCode(error);
    const ctx = getLogContext();
    if (error && typeof error === 'object') {
      if (ctx?.seenErrors.has(error)) return { errorCode, errorRepeated: true };
      ctx?.seenErrors.add(error);
    }
    const { name, message, code: _code, stack, cause, errors, ...details } = properties;
    return { errorCode, ...(name === undefined ? {} : { errorName: name }),
      ...(message === undefined ? {} : { errorMessage: message }), ...(stack === undefined ? {} : { stack }),
      ...(cause === undefined ? {} : { cause }), ...(errors === undefined ? {} : { errors }),
      ...(Object.keys(details).length ? { errorDetails: details } : {}) };
  }
  function write(level: LogLevel, event: string, fields: Record<string, unknown> = {}, body?: PreparedBody) {
    if (closing || !core.isLevelEnabled(level)) return;
    try {
      const ctx = getLogContext();
      if (Object.getPrototypeOf(fields) !== Object.prototype && Object.getPrototypeOf(fields) !== null) throw new Error('Unsafe metadata');
      const descriptors = Object.entries(Object.getOwnPropertyDescriptors(fields)).filter(([, descriptor]) => descriptor.enumerable);
      const data: Record<string, unknown> = Object.create(null);
      for (const [key, descriptor] of descriptors.slice(0, 128)) data[key] = 'value' in descriptor ? descriptor.value : omission('unsafe-accessor');
      if (descriptors.length > 128) data.metadataOmittedReason = 'field-count-limit';
      const internalRequestId = data.internalRequestId;
      delete data.internalRequestId;
      delete data.level; // Pino owns the level field; metadata cannot create a duplicate/spoof it.
      if (!config.LOG_INCLUDE_STACK) delete data.stack;
      const privateBody = data.suppressErrorBodies === true; delete data.suppressErrorBodies;
      const error = data.error; delete data.error;
      if (error !== undefined) {
        Object.defineProperty(data, ERROR_DIAGNOSTICS, { value: true });
        const details = errorDetails(error), operationCode = data.errorCode;
        Object.assign(data, details);
        if (details.errorCode === null && operationCode !== undefined) data.errorCode = operationCode;
        else if (operationCode !== undefined && operationCode !== details.errorCode) data.operationErrorCode = operationCode;
      }
      if (privateBody || (error && typeof error === 'object' && hasPrivateHttpBody(error))) Object.defineProperty(data, PRIVATE_HTTP_BODY, { value: true });
      const masked = maskValue(data, { secrets: secrets(), additionalFields, includeStack: config.LOG_INCLUDE_STACK }) as Record<string, unknown>;
      core[level]({ ...masked, ...(body && prepared.has(body) ? body : {}),
        timestamp: (options.timestamp?.() ?? new Date()).toISOString(), event: events.has(event) ? event : 'DIAGNOSTIC',
        requestId: ctx?.requestId ?? (typeof internalRequestId === 'string' ? internalRequestId : randomUUID()),
        ...(ctx?.spanId ? { spanId: ctx.spanId, parentSpanId: ctx.parentSpanId ?? null } : {}),
        ...(ctx?.transaction.id ? { transactionId: '***MASKED***', transactionRef: ctx.transaction.ref } : {}),
      });
    } catch { fallback('LOG_SERIALIZATION_FAILED'); }
  }
  function freeze(value: unknown): void {
    if (!value || typeof value !== 'object' || Object.isFrozen(value)) return;
    Object.freeze(value); for (const child of Object.values(value)) freeze(child);
  }
  function prepareBody(value: unknown, rawText = false, contentType?: string): PreparedBody {
    let result: PreparedBody;
    if (rawText && (typeof value === 'string' || value instanceof Uint8Array)) {
      const bytes = typeof value === 'string' ? Buffer.from(value) : value;
      const textual = !contentType || /^(?:text\/(?!event-stream\b)[a-z0-9.+-]+|application\/(?:[a-z0-9.+-]*(?:json|xml|yaml)|x-www-form-urlencoded))(?:\s*;|$)/i.test(contentType);
      if (bytes.byteLength > 1048576) result = { bodyOmittedReason: 'inspection-limit', loggedBytes: 0 };
      else {
        try {
          const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
          if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(text)) result = { bodyOmittedReason: 'non-textual-content', loggedBytes: 0 };
          else {
            let parsed: unknown, readable = textual;
            if (/^application\/x-www-form-urlencoded(?:;|$)/i.test(contentType ?? '')) parsed = safeUrl('?' + text, secrets(), false, additionalFields).slice(1);
            else { try { parsed = JSON.parse(text); readable = true; } catch { parsed = text; } }
            result = readable ? boundedBody(parsed, config.LOG_HTTP_BODY_MAX_BYTES, { secrets: secrets(), additionalFields }) :
              { bodyOmittedReason: 'binary-or-streaming-content', loggedBytes: 0 };
          }
        } catch { result = { bodyOmittedReason: 'invalid-utf8', loggedBytes: 0 }; }
      }
    } else result = boundedBody(value, config.LOG_HTTP_BODY_MAX_BYTES, { secrets: secrets(), additionalFields });
    freeze(result); prepared.add(result); return result;
  }
  return {
    config,
    enabled: (level: LogLevel) => !closing && core.isLevelEnabled(level),
    emit: write,
    prepareBody,
    wantsBody: (status: number) => !closing && core.isLevelEnabled('debug') && (config.LOG_HTTP_BODY === 'all' || (config.LOG_HTTP_BODY === 'errors' && status >= 400)),
    writeBody(event: 'HTTP_RESPONSE_BODY_IN' | 'HTTP_RESPONSE_BODY_OUT', fields: Record<string, unknown>, body: PreparedBody) {
      if (!prepared.has(body)) { write('warn', 'HTTP_BODY_OMITTED', { reason: 'unprepared-body' }); return; }
      if (body.truncated) write('warn', 'HTTP_BODY_TRUNCATED', { ...fields, originalBytes: body.originalBytes, loggedBytes: body.loggedBytes });
      if (body.bodyOmittedReason) write('warn', 'HTTP_BODY_OMITTED', { ...fields, reason: body.bodyOmittedReason });
      write('debug', event, fields, body);
    },
    operation(channel: 'process' | 'REST') {
      const requestId = getLogContext()?.requestId ?? randomUUID(), started = now();
      return { log(event: string, outcome: Outcome, errorCode: unknown = null) {
        const safeEvent = lifecycleEvents.includes(event) ? event : 'analysis_failed';
        const safeOutcome = ['started', 'success', 'failure', 'timeout'].includes(outcome) ? outcome : 'failure';
        const level = safeOutcome === 'failure' || safeOutcome === 'timeout' ? 'error' : 'info';
        write(level, safeEvent, { internalRequestId: requestId, interface: channel === 'REST' ? channel : 'process',
          durationMs: Math.max(0, Math.round(now() - started)), outcome: safeOutcome, errorCode: errorCode === null && level === 'info' ? null : allowedCode(errorCode) });
      } };
    },
    flush: () => transport.flush(),
    close(timeoutMs = 1000) {
      closing ??= transport.close(timeoutMs).then(() => {
        if (!options.stdout) void transport.flush().finally(() => process.stdout.off('error', stdoutError));
      });
      return closing;
    },
    get dropped() { return transport.dropped; },
  };
}
