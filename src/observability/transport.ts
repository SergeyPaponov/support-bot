import { promises as fs, constants } from 'node:fs';
import type { FileHandle } from 'node:fs/promises';
import { join } from 'node:path';
import type { LoggingConfig } from './config.js';

export type Diagnostic = (code: string) => void;
/** Strict pre-write rotation. Only the active file and .1 through .4 are managed.
 * One owner process per directory/file set. Close handles before rename for Windows.
 */
export class RotatingFileWriter {
  private handle?: FileHandle;
  private size = 0;
  private initialized = false;
  constructor(private config: LoggingConfig, private diagnostic: Diagnostic = () => {}) {}
  private path(index = 0) { return join(this.config.LOG_DIR, this.config.LOG_FILE_NAME + (index ? '.' + index : '')); }
  private async remove(path: string) { await fs.unlink(path).catch(error => { if (error.code !== 'ENOENT') throw error; }); }
  private async initialize() {
    await fs.mkdir(this.config.LOG_DIR, { recursive: true, mode: 0o700 });
    for (let i = 0; i < 5; i++) {
      const path = this.path(i);
      const stat = await fs.lstat(path).catch(error => { if (error.code !== 'ENOENT') throw error; return undefined; });
      if (!stat) continue;
      if (!stat.isFile() || stat.isSymbolicLink()) throw new Error('Unsafe log destination');
      if (i >= this.config.LOG_MAX_FILES || stat.size > this.config.LOG_MAX_FILE_SIZE_BYTES) {
        await this.remove(path); this.diagnostic('EXISTING_LOG_EVICTED'); continue;
      }
      // Repair a partial final record after an interrupted write, never append to it.
      const data = await fs.readFile(path);
      const end = data.lastIndexOf(10) + 1;
      if (end !== data.length) await fs.truncate(path, end);
      let valid = true;
      for (const line of data.subarray(0, end).toString('utf8').split('\n').filter(Boolean)) {
        try { JSON.parse(line); } catch { valid = false; break; }
      }
      if (!valid) { await this.remove(path); this.diagnostic('INVALID_EXISTING_LOG_EVICTED'); }
    }
    this.size = (await fs.stat(this.path()).catch(error => { if (error.code !== 'ENOENT') throw error; return undefined; }))?.size ?? 0;
    this.initialized = true;
  }
  private async open() {
    this.handle = await fs.open(this.path(), constants.O_WRONLY | constants.O_CREAT | constants.O_APPEND | (constants.O_NOFOLLOW ?? 0), 0o600);
  }
  private async rotate() {
    await this.handle?.close(); this.handle = undefined;
    await this.remove(this.path(this.config.LOG_MAX_FILES - 1));
    for (let i = this.config.LOG_MAX_FILES - 2; i >= 0; i--) {
      await fs.rename(this.path(i), this.path(i + 1)).catch(error => { if (error.code !== 'ENOENT') throw error; });
    }
    this.size = 0;
  }
  async write(line: string) {
    const buffer = Buffer.from(line);
    if (buffer.length > this.config.LOG_MAX_FILE_SIZE_BYTES) throw new Error('Oversized log record');
    if (!this.initialized) await this.initialize();
    if (this.size + buffer.length > this.config.LOG_MAX_FILE_SIZE_BYTES) await this.rotate();
    if (!this.handle) await this.open();
    const originalSize = this.size;
    try {
      let offset = 0;
      while (offset < buffer.length) {
        const { bytesWritten } = await this.handle!.write(buffer, offset, buffer.length - offset);
        if (!bytesWritten) throw new Error('Incomplete log write');
        offset += bytesWritten;
      }
      this.size += buffer.length;
    } catch (error) {
      await this.handle?.truncate(originalSize).catch(() => {});
      throw error;
    }
  }
  async flush() { await this.handle?.sync(); }
  async close() { await this.handle?.close(); this.handle = undefined; }
}

/** Pino destination with a bounded single-process FIFO; no unbounded stream buffers. */
export class BoundedLogTransport {
  private pendingBytes = 0;
  private queue: string[] = [];
  private running = false;
  private closing = false;
  private fileFailed = false;
  private stdoutFailed = false;
  private waiters: (() => void)[] = [];
  private notified = new Set<string>();
  private file?: RotatingFileWriter;
  readonly maxQueueBytes = 1048576;
  dropped = 0;
  constructor(private config: LoggingConfig, private stdout: (line: string) => void | Promise<void>,
    private fallback: Diagnostic, file?: RotatingFileWriter) {
    if (config.LOG_DESTINATION !== 'stdout') this.file = file ?? new RotatingFileWriter(config, code => this.report(code));
  }
  private report(code: string) {
    if (this.notified.has(code)) return;
    this.notified.add(code);
    try { this.fallback(code); } catch { /* Never recursively log a failing diagnostic sink. */ }
  }
  write(raw: string) {
    if (this.closing) return;
    let line = raw;
    if (Buffer.byteLength(line) > this.config.LOG_MAX_FILE_SIZE_BYTES) {
      const record = JSON.parse(line);
      line = JSON.stringify({ timestamp: record.timestamp, level: 'warn', event: 'LOG_RECORD_TRUNCATED', requestId: record.requestId,
        truncated: true, originalBytes: Buffer.byteLength(line), reason: 'file-record-limit' }) + '\n';
    }
    const bytes = Buffer.byteLength(line);
    if (this.pendingBytes + bytes > this.maxQueueBytes) { this.dropped++; this.report('LOG_QUEUE_FULL'); return; }
    this.pendingBytes += bytes; this.queue.push(line);
    if (!this.running) { this.running = true; void this.drain(); }
  }
  private async drain() {
    while (this.queue.length) {
      const line = this.queue.shift()!;
      if (this.config.LOG_DESTINATION !== 'file' && !this.stdoutFailed) {
        try { await this.stdout(line); } catch { this.stdoutFailed = true; this.report('STDOUT_WRITE_FAILED'); }
      }
      if (this.file && !this.fileFailed) {
        try { await this.file.write(line); } catch {
          this.fileFailed = true; this.report('FILE_WRITE_FAILED');
          await this.file.close().catch(() => {});
        }
      }
      // A file-only configuration degrades to safe stdout if its file becomes unavailable.
      if (this.config.LOG_DESTINATION === 'file' && this.fileFailed && !this.stdoutFailed) {
        try { await this.stdout(line); } catch { this.stdoutFailed = true; this.report('STDOUT_WRITE_FAILED'); }
      }
      this.pendingBytes -= Buffer.byteLength(line);
    }
    this.running = false;
    const waiters = this.waiters.splice(0); for (const resolve of waiters) resolve();
  }
  async flush() {
    if (this.running) await new Promise<void>(resolve => this.waiters.push(resolve));
    if (!this.fileFailed) await this.file?.flush().catch(() => { this.fileFailed = true; this.report('FILE_FLUSH_FAILED'); });
  }
  async close(timeoutMs = 1000) {
    this.closing = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    await Promise.race([
      this.flush().then(() => this.file?.close().catch(() => this.report('FILE_CLOSE_FAILED'))),
      new Promise<void>(resolve => { timer = setTimeout(() => { this.report('LOGGER_FLUSH_TIMEOUT'); resolve(); }, timeoutMs); }),
    ]);
    clearTimeout(timer);
  }
}
