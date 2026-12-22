// One fixed-size set per logger (one logger in the service). No request history or dynamic keys.
const bounds = [10, 50, 100, 500, 1000, 5000, 30000, 60000];
function series() {
  const stats = { requests: 0, failed: 0, completed: 0, partial: 0, active: 0,
    durationMs: { count: 0, sum: 0, min: 0, max: 0, upperBounds: [...bounds], buckets: bounds.map(() => 0).concat(0) } };
  return {
    stats,
    start() {
      stats.requests++;
      stats.active++;
      const start = performance.now();
      let finished = false;
      return (outcome: 'completed' | 'failed' | 'partial') => {
        if (finished) return;
        finished = true;
        stats.active--;
        stats[outcome]++;
        const ms = Math.max(0, performance.now() - start);
        const d = stats.durationMs;
        d.min = d.count ? Math.min(d.min, ms) : ms;
        d.max = Math.max(d.max, ms);
        d.sum += ms;
        d.count++;
        const index = bounds.findIndex(limit => ms <= limit);
        const bucket = index < 0 ? bounds.length : index;
        d.buckets[bucket] = d.buckets[bucket]! + 1;
      };
    },
  };
}

export function createMetrics() {
  const http = series(), analysis = series(), upstream = series(), llm = series();
  let llmSecurityBlocks = 0;
  return Object.freeze({
    http: http.start, analysis: analysis.start, upstream: upstream.start, llm: llm.start,
    blockLlm() { llmSecurityBlocks++; },
    snapshot: () => structuredClone({ uptimeSeconds: process.uptime(), llmSecurityBlocks,
      http: http.stats, analysis: analysis.stats, upstream: upstream.stats, llm: llm.stats }),
  });
}
