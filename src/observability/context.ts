import { AsyncLocalStorage } from 'node:async_hooks';
import { createHmac, randomBytes, randomUUID } from 'node:crypto';
import type { Logger } from '../logger.js';

export type LogContext = {
  logger: Logger; requestId: string; spanId?: string; parentSpanId?: string;
  transaction: { id?: string; ref?: string }; privacy: { limited: boolean };
  secrets: Set<string>; seenErrors: WeakSet<object>; http: { errorCode?: string };
};
const storage = new AsyncLocalStorage<LogContext>();
const correlationKey = randomBytes(32); // Request correlation without persisting a raw transaction ID.
let backgroundLogger: Logger | undefined;
export const getLogContext = () => storage.getStore();
export const getLogger = () => storage.getStore()?.logger ?? backgroundLogger;
export function setDefaultLogger(logger: Logger | undefined) { backgroundLogger = logger; }
export function withLogContext<T>(context: LogContext, fn: () => T): T { return storage.run(context, fn); }
export function createLogContext(logger: Logger, secrets: string[] = []): LogContext {
  return { logger, requestId: randomUUID(), spanId: randomUUID(), transaction: {}, privacy: { limited: false },
    secrets: new Set(secrets.filter(Boolean)), seenErrors: new WeakSet(), http: {} };
}
export function runWithLogContext<T>(logger: Logger, fn: () => T, secrets: string[] = []): T {
  return withLogContext(createLogContext(logger, secrets), fn);
}
export function rememberSensitive(value: string) {
  const context = getLogContext();
  if (!context || !value || context.secrets.has(value)) return;
  if (context.secrets.size >= 256 || value.length > 4096) { context.privacy.limited = true; return; }
  context.secrets.add(value);
}
export function setTransactionContext(transactionId: string) {
  const context = getLogContext();
  if (!context) return;
  context.transaction.id = transactionId;
  context.transaction.ref = createHmac('sha256', correlationKey).update(transactionId).digest('hex').slice(0, 32);
  rememberSensitive(transactionId);
}
