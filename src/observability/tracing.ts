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
      logger.emit('debug', 'FUNCTION_ENTER', { module, functionName, outcome: 'started' });
      const success = (result: unknown) => {
        logger.emit('debug', 'FUNCTION_EXIT', { module, functionName, outcome: 'completed', durationMs: Math.max(0, performance.now() - started) });
        return result;
      };
      const failure = (error: unknown): never => {
        logger.emit('error', 'FUNCTION_ERROR', { module, functionName, outcome: 'failed', durationMs: Math.max(0, performance.now() - started), error });
        throw error;
      };
      try {
        const result = Reflect.apply(fn, this, args);
        if (!result || typeof result.then !== 'function') return success(result);
        const completion = Promise.resolve(result).then(success, failure);
        const settle = logger.settleOutput;
        return settle ? completion.finally(settle) : completion;
      } catch (error) { return failure(error); }
    });
  } as T;
}

type Outcome = 'completed' | 'partial' | 'failed' | 'blocked' | 'skipped';

// Use only static task names and safe decision codes. Never inspect inputs or results.
export function startTask(module: string, functionName: string, taskName: string, visible = false) {
  const logger = getLogger(), start = performance.now();
  const fields = { module, functionName, taskName, stage: taskName };
  const level = visible ? 'info' : 'debug';
  logger?.emit(level, 'TASK_STARTED', { ...fields, outcome: 'started' });
  let done = false;
  return (outcome: Outcome, reasonCode?: string) => {
    if (done) return;
    done = true;
    logger?.emit(outcome === 'failed' || outcome === 'blocked' ? 'warn' : level, 'TASK_FINISHED',
      { ...fields, outcome, reasonCode, durationMs: performance.now() - start });
  };
}

export function skipTask(module: string, functionName: string, taskName: string, reasonCode: string) {
  getLogger()?.emit('debug', 'TASK_FINISHED', { module, functionName, taskName, stage: taskName,
    outcome: 'skipped', reasonCode, durationMs: 0 });
}

export function observeStep<T>(module: string, functionName: string, taskName: string, run: () => T): T {
  const finish = startTask(module, functionName, taskName);
  try {
    const value = run();
    finish('completed');
    return value;
  } catch (error) {
    finish('failed', taskName + '_FAILED');
    throw error;
  }
}
