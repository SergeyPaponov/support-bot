import { createServer } from 'node:http';
import { writeSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { createApp } from './app.js';
import { readConfig } from './config.js';
import { Lifecycle } from './lifecycle.js';
import { createLogger, type Logger } from './logger.js';
import { installShutdown } from './shutdown.js';
import { readLoggingConfig } from './observability/config.js';
import { runWithLogContext, setDefaultLogger } from './observability/context.js';
import { traceFunction } from './observability/tracing.js';
import { logHttpParserErrors } from './observability/http.js';

/** Shared production bootstrap. A logger/configuration failure never prints raw errors. */
export function startRuntime() {
  let logger: Logger;
  try {
    logger = createLogger({ config: readLoggingConfig(process.env), knownSecrets:
      [process.env.SERVER_API_KEY, process.env.APIC_TOKEN, process.env.LLM_API_KEY].filter((s): s is string => !!s) });
  } catch {
    try { writeSync(2, JSON.stringify({ timestamp: new Date().toISOString(), level: 'fatal', event: 'startup_failed',
      requestId: randomUUID(), errorCode: 'LOGGER_INITIALIZATION_FAILED' }) + '\n'); } catch {}
    process.exitCode = 1; return undefined;
  }
  setDefaultLogger(logger);
  return runWithLogContext(logger, () => {
    const startup = logger.operation('process');
    startup.log('startup', 'started');
    try {
      const config = traceFunction('config', 'readConfig', readConfig)(process.env);
      const lifecycle = new Lifecycle();
      const app = traceFunction('runtime', 'createApp', createApp)(config, undefined, { lifecycle, logger });
      const server = createServer(app);
      logHttpParserErrors(server, logger);
      let fatal = false;
      const shutdown = installShutdown({ server, lifecycle, logger, timeoutMs: config.SHUTDOWN_TIMEOUT_MS,
        exit: code => process.exit(fatal ? 1 : code) });
      const fatalError = (error: unknown) => {
        if (fatal) return; fatal = true; lifecycle.drain();
        logger.emit('fatal', 'APPLICATION_FATAL', { error });
        void logger.close(1000).then(() => process.exit(1), () => process.exit(1));
      };
      process.on('uncaughtException', fatalError);
      process.on('unhandledRejection', fatalError);
      server.once('error', error => {
        lifecycle.drain(); shutdown.dispose();
        process.off('uncaughtException', fatalError); process.off('unhandledRejection', fatalError);
        logger.emit('fatal', 'startup_failed', { errorCode: 'STARTUP_FAILED' });
        void logger.close(1000).then(() => { process.exitCode = 1; });
      });
      server.listen(config.PORT, config.HOST, () => {
        if (lifecycle.markReady()) startup.log('ready', 'success');
      });
      return server;
    } catch {
      logger.emit('fatal', 'startup_failed', { errorCode: 'STARTUP_FAILED' });
      void logger.close(1000).then(() => { process.exitCode = 1; });
      return undefined;
    }
  });
}
