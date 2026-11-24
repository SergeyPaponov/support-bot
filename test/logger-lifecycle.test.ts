import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { promises as fs } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createLogger } from '../src/logger.js';
import { config } from './operational-fixtures.js';

for (const mode of ['exception', 'rejection']) test(`fatal ${mode} exits 1 after bounded safe logging`, { timeout: 10000 }, async () => {
  const env = { ...process.env, ...Object.fromEntries(Object.entries(config).map(([k, v]) => [k, String(v)])), HOST: '127.0.0.1', PORT: '0', LOG_DESTINATION: 'stdout' };
  delete (env as NodeJS.ProcessEnv).DATA_POLICY_FILE;
  const child = spawn(process.execPath, ['--import', 'tsx', 'test/fatal-child.ts', mode], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let stdout = '', stderr = '';
  child.stdout.on('data', chunk => { stdout += chunk; }); child.stderr.on('data', chunk => { stderr += chunk; });
  assert.deepEqual(await once(child, 'close'), [1, null]);
  const records = stdout.trim().split('\n').map(line => JSON.parse(line));
  assert.ok(records.some(r => r.event === 'APPLICATION_FATAL' && r.level === 'fatal'));
  assert.ok(!(stdout + stderr).includes('synthetic-private-fatal-value')); assert.equal(stderr, '');
});

test('close is idempotent and flushes all accepted records to a file before resolving', async () => {
  const dir = await fs.mkdtemp(join(tmpdir(), 'support-log-flush-'));
  const logger = createLogger({ config: { LOG_DESTINATION: 'file', LOG_DIR: dir } });
  try {
    for (let n = 0; n < 100; n++) logger.emit('info', 'DIAGNOSTIC', { n });
    const first = logger.close(5000); assert.equal(logger.close(5000), first); await first;
    const rows = (await fs.readFile(join(dir, 'support-bot.log'), 'utf8')).trim().split('\n').map(line => JSON.parse(line));
    assert.equal(rows.length, 100); assert.equal(rows.at(-1).n, 99);
  } finally { await logger.close(); await fs.rm(dir, { recursive: true, force: true }); }
});
