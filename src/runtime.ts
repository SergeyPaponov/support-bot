import { createServer } from 'node:http';
import { writeSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { createApp } from './app.js';
import { configuredSecrets, readConfig, SplunkCaError, ConfigurationError, validateRuntime, connectorUrl } from './config.js';
import { Lifecycle } from './lifecycle.js';
import { createLogger, type Logger } from './logger.js';
import { installShutdown } from './shutdown.js';
import { parseDisclosure } from './llm/test-release-config.js';
import { LoggingConfigError } from './observability/config.js';
import { runWithLogContext, setDefaultLogger } from './observability/context.js';
import { traceFunction, startTask } from './observability/tracing.js';
import { logHttpParserErrors } from './observability/http.js';

/** Shared production bootstrap. A logger/configuration failure never prints raw errors. */
export function startRuntime() {
  const env={...process.env};
  let logger: Logger;
  try {
    logger = createLogger({ config: env, knownSecrets: configuredSecrets(env) });
  } catch (error) {
    try { writeSync(2, JSON.stringify({ timestamp: new Date().toISOString(), level: 'fatal', event: 'startup_failed',
      requestId: randomUUID(), errorCode: 'LOGGER_INITIALIZATION_FAILED',
      parameters:error instanceof LoggingConfigError ? error.parameters : undefined }) + '\n'); } catch {}
    process.exitCode = 1; return undefined;
  }
  setDefaultLogger(logger);
  return runWithLogContext(logger, () => {
    const startup = logger.operation('process');
    startup.log('startup', 'started');
    const started = performance.now();
    let endTask: ReturnType<typeof startTask> | undefined;
    try {
      const report=(status:string,fields:Record<string,unknown>={})=>logger.emit('info','DIAGNOSTIC',
        {module:'config',functionName:'startRuntime',status,...fields});
      report('CONFIGURATION_LOADING',{outcome:'started'});
      const config = traceFunction('config', 'readConfig', readConfig)(env);
      const ready=validateRuntime(config);
      const splunkTls={client:'Splunk',environment:config.APP_ENV,tlsVerify:config.SPLUNK_TLS_VERIFY,
        customCaConfigured:!!config.SPLUNK_CA_FILE};
      report('SPLUNK_TLS_VALIDATED',splunkTls);
      if (!config.SPLUNK_TLS_VERIFY) logger.emit('warn','SPLUNK_TLS_VERIFICATION_DISABLED',{
        ...splunkTls,message:'TLS certificate verification is disabled for Splunk. This setting is permitted only for local debugging.'});
      if (config.LLM_MODE==='test') {
        try { parseDisclosure(config.LLM_TEST_DISCLOSURE); }
        catch { throw new ConfigurationError(['LLM_TEST_DISCLOSURE']); }
      }
      report('CONFIGURATION_VALIDATED',{outcome:'completed',durationMs:performance.now()-started});
      endTask = startTask('runtime','startRuntime','INITIALIZE_COMPONENTS',true);
      const lifecycle = new Lifecycle();
      const app = traceFunction('runtime', 'createApp', createApp)(config, undefined, { lifecycle, logger });
      endTask('completed');
      // Only origins are logged. Selectors, query strings and credentials stay private.
      const origin=(url?:string)=>url ? new URL(url).origin : undefined;
      report('APPLICATION_CONFIGURATION_SUMMARY',{
        environment:config.APP_ENV,logLevel:config.LOG_LEVEL,logFormat:config.LOG_FORMAT,mode:config.LLM_MODE,
        splunk:origin(config.SPLUNK_HOSTNAME),analytics:origin(config.APIC_PLATFORM_URL),
        management:origin(config.APIC_SPEC_URL_TEMPLATE),authentication:origin(config.APIC_TOKEN_URL),
        connector:config.LLM_MODE==='test'?origin(connectorUrl(config)):undefined,
        concurrency:config.MAX_CONCURRENT_ANALYSES,upstreamTimeoutMs:config.UPSTREAM_TIMEOUT_MS,
        llmTimeoutMs:config.LLM_TIMEOUT_MS,llmMaxBytes:config.LLM_MAX_RESPONSE_BYTES,
        maxEvents:config.SPLUNK_MAX_EVENTS,maxBytes:config.SPLUNK_MAX_RESPONSE_BYTES,
        pageSize:config.APIC_PAGE_SIZE,shutdownMs:config.SHUTDOWN_TIMEOUT_MS,analysisEnabled:ready,
      });
      if (!ready) logger.emit('warn','DIAGNOSTIC',{module:'config',errorCode:'SPLUNK_CONFIG',status:'HEALTH_ONLY'});
      endTask = startTask('runtime','startRuntime','HTTP_LISTEN',true);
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
        endTask?.('failed','STARTUP_FAILED');
        lifecycle.drain(); shutdown.dispose();
        process.off('uncaughtException', fatalError); process.off('unhandledRejection', fatalError);
        logger.emit('fatal', 'startup_failed', { errorCode: 'STARTUP_FAILED', error });
        void logger.close(1000).then(() => { process.exitCode = 1; });
      });
      server.listen(config.PORT, config.HOST, () => {
        endTask?.('completed');
        if (ready && lifecycle.markReady()) startup.log('ready', 'success');
      });
      return server;
    } catch (error) {
      endTask?.('failed','STARTUP_FAILED');
      const parameters=error instanceof ConfigurationError ? error.parameters :
        error instanceof Error && error.message==='Invalid or unreadable sanitization policy' ? ['DATA_POLICY_FILE'] : undefined;
      if (parameters) logger.emit('error','DIAGNOSTIC',{module:'config',status:'CONFIGURATION_INVALID',outcome:'failed',durationMs:performance.now()-started,parameters,
        ...(error instanceof SplunkCaError ? {client:'Splunk',reason:error.reason,diagnosticCode:error.diagnosticCode} : {})});
      logger.emit('fatal', 'startup_failed', { errorCode: 'STARTUP_FAILED' });
      void logger.close(1000).then(() => { process.exitCode = 1; });
      return undefined;
    }
  });
}
