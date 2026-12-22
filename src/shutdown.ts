import type { Server } from 'node:http';
import type { EventEmitter } from 'node:events';
import type { Lifecycle } from './lifecycle.js';
import type { Logger } from './logger.js';
import { runWithLogContext } from './observability/context.js';
import { traceFunction, startTask } from './observability/tracing.js';

export function installShutdown(options: {
  server: Pick<Server, 'close' | 'closeAllConnections'>;
  lifecycle: Lifecycle; logger: Logger; timeoutMs: number;
  signals?: EventEmitter; exit?: (code: number) => void;
  schedule?: (callback: () => void, delay: number) => () => void;
}) {
  const { server, lifecycle, logger, timeoutMs } = options;
  const signals = options.signals ?? process;
  const exit = options.exit ?? ((code: number) => process.exit(code));
  const schedule = options.schedule ?? ((callback, delay) => {
    const timer = setTimeout(callback, delay); return () => clearTimeout(timer);
  });
  let started = false;
  let finished = false;
  let cancel = () => {};
  function shutdown() {
    if (started) return;
    started = true;
    runWithLogContext(logger, traceFunction('shutdown', 'beginShutdown', () => {
      lifecycle.drain();
      const log = logger.operation('process');
      log.log('shutdown_started', 'started');
      const drained = startTask('shutdown','beginShutdown','DRAIN_CONNECTIONS',true);
      let closed = false;
      let idle = false;
      function complete() {
        if (finished || !closed || !idle) return;
        finished = true; cancel(); lifecycle.stop();
        drained('completed');
        log.log('shutdown_completed', 'success');
        void logger.close(Math.min(1000, timeoutMs)).then(() => exit(0), () => exit(0));
      }
      cancel = schedule(() => {
        if (finished) return;
        finished = true; lifecycle.stop();
        drained('failed','SHUTDOWN_TIMEOUT');
        log.log('shutdown_timeout', 'timeout', 'SHUTDOWN_TIMEOUT');
        // Never destroy active connections before the full application budget expires.
        server.closeAllConnections();
        void logger.close(Math.min(1000, timeoutMs)).then(() => exit(1), () => exit(1));
      }, timeoutMs);
      server.close(() => { closed = true; complete(); });
      // HTTP close alone is insufficient when a client disconnected mid-analysis.
      void lifecycle.whenIdle().then(() => { idle = true; complete(); });
    }));
  }
  signals.on('SIGINT', shutdown);
  signals.on('SIGTERM', shutdown);
  return {
    shutdown,
    dispose() { cancel(); signals.off('SIGINT', shutdown); signals.off('SIGTERM', shutdown); },
  };
}
