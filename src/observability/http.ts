import type { Request, Response, NextFunction } from 'express';
import { performance } from 'node:perf_hooks';
import type { Server } from 'node:http';
import type { Logger, PreparedBody } from '../logger.js';
import { createLogContext, runWithLogContext, withLogContext } from './context.js';

/** Parser failures happen before Express. Never inspect rawPacket, headers or sockets. */
export function logHttpParserErrors(server: Server, logger: Logger) {
  const seen = new WeakSet<object>();
  server.on('clientError', (error: Error & { code?: string }, socket) => {
    if (seen.has(socket)) { socket.destroy(); return; }
    seen.add(socket);
    logger.metrics.http()('failed');
    runWithLogContext(logger, () => {
      const metadata = { direction: 'incoming', method: 'UNKNOWN', path: '/', url: '/' };
      logger.emit('info', 'HTTP_REQUEST_IN', metadata);
      if (error.code === 'ECONNRESET' || !socket.writable) {
        logger.emit('warn', 'HTTP_REQUEST_ABORTED', { ...metadata, status: null, errorCode: 'ECONNRESET', error });
        socket.destroy(); return;
      }
      const status = error.code === 'HPE_HEADER_OVERFLOW' ? 431 : 400;
      logger.emit('warn', 'HTTP_REQUEST_ERROR', { ...metadata, status, errorCode: 'INVALID_BODY', error });
      logger.emit('info', 'HTTP_RESPONSE_OUT', { ...metadata, status, durationMs: 0 });
      // Match Node's default parser-error response and close the invalid connection.
      socket.end(`HTTP/1.1 ${status} ${status === 431 ? 'Request Header Fields Too Large' : 'Bad Request'}\r\nConnection: close\r\n\r\n`);
    });
  });
}

/** First middleware, before probes/auth/body parsing. Never captures request bodies. */
export function incomingHttp(logger: Logger, secrets: string[]) {
  return (req: Request, res: Response, next: NextFunction) => {
    const finishHttp = logger.metrics.http();
    const context = createLogContext(logger, secrets), started = performance.now();
    const method = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'].includes(req.method) ? req.method : 'OTHER';
    const metadata = { direction: 'incoming', method, path: req.path, url: req.originalUrl };
    let finished = false, captured: PreparedBody | undefined;
    const originalJson = res.json, originalSend = res.send;
    let jsonDepth = 0;
    res.json = function(body: unknown) {
      if (logger.wantsBody(this.statusCode)) captured = logger.prepareBody(body);
      jsonDepth++;
      try { return originalJson.call(this, body); } finally { jsonDepth--; }
    };
    res.send = function(body: unknown) {
      if (!jsonDepth && logger.wantsBody(this.statusCode)) captured = logger.prepareBody(body, typeof body === 'string');
      return originalSend.call(this, body);
    };
    res.setHeader('X-Request-Id', context.requestId);
    res.once('finish', () => withLogContext(context, () => {
      if (finished) return; finished = true;
      finishHttp(res.statusCode >= 400 ? 'failed' : 'completed');
      const status = res.statusCode, durationMs = performance.now() - started;
      logger.emit('info', 'HTTP_RESPONSE_OUT', { ...metadata, status, durationMs });
      if (status >= 400) logger.emit(status >= 500 ? 'error' : 'warn', 'HTTP_REQUEST_ERROR', { ...metadata, status, durationMs,
        errorCode: context.http.errorCode ?? ({ 400: 'INVALID_INPUT', 401: 'UNAUTHORIZED', 403: 'ORIGIN_FORBIDDEN', 404: 'NOT_FOUND', 413: 'INVALID_BODY' } as Record<number, string>)[status] ?? 'INTERNAL_ERROR' });
      if (logger.wantsBody(status)) {
        if (captured) logger.writeBody('HTTP_RESPONSE_BODY_OUT', { ...metadata, status }, captured);
        else logger.emit('debug', 'HTTP_RESPONSE_BODY_OUT', { ...metadata, status, bodyOmittedReason: 'streaming-or-unsupported-content', loggedBytes: 0 });
      }
    }));
    const aborted = () => withLogContext(context, () => {
      if (finished) return; finished = true;
      finishHttp('failed');
      logger.emit('warn', 'HTTP_REQUEST_ABORTED', { ...metadata, status: null, durationMs: performance.now() - started });
    });
    req.once('aborted', aborted); res.once('close', aborted);
    withLogContext(context, () => { logger.emit('info', 'HTTP_REQUEST_IN', metadata); next(); });
  };
}
