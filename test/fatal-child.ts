import { startRuntime } from '../src/runtime.js';
const server = startRuntime();
server?.once('listening', () => {
  if (process.argv[2] === 'rejection') void Promise.reject(new Error('synthetic-private-fatal-value'));
  else setImmediate(() => { throw new Error('synthetic-private-fatal-value'); });
});
