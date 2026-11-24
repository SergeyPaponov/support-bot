import { randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { createLogContext, getLogContext, getLogger, withLogContext } from './context.js';

/** Explicit project-owned boundaries only. Return/throw semantics and this are preserved. */
export function traceFunction<T extends (this: any, ...args: any[]) => any>(module: string, functionName: string, fn: T): T {
  return function(this: ThisParameterType<T>, ...args: Parameters<T>) {
    const logger = getLogger();
    if (!logger) return Reflect.apply(fn, this, args);
    const parent = getLogContext();
    if (!logger.config.LOG_FUNCTION_TRACE) {
      return parent ? Reflect.apply(fn, this, args) :
        withLogContext(createLogContext(logger), () => Reflect.apply(fn, this, args));
    }
    const context = { ...(parent ?? createLogContext(logger)), spanId: randomUUID(), parentSpanId: parent?.spanId };
    return withLogContext(context, () => {
      const started = performance.now();
      logger.emit('debug', 'FUNCTION_ENTER', { module, functionName });
      const success = (result: unknown) => {
        logger.emit('debug', 'FUNCTION_EXIT', { module, functionName, durationMs: Math.max(0, performance.now() - started) });
        return result;
      };
      const failure = (error: unknown): never => {
        logger.emit('error', 'FUNCTION_ERROR', { module, functionName, durationMs: Math.max(0, performance.now() - started), error });
        throw error;
      };
      try {
        const result = Reflect.apply(fn, this, args);
        return result && typeof result.then === 'function' ? Promise.resolve(result).then(success, failure) : success(result);
      } catch (error) { return failure(error); }
    });
  } as T;
}
