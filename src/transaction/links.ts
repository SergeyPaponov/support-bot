import { Budget, headers } from '../sanitization/formats.js';
import type { Policy } from '../sanitization/policy.js';
import { parseStructured } from '../sanitization/structured-json.js';
import { transactionAnalysisInput } from '../contracts.js';
import { object, type EvidenceStore } from './evidence.js';
import { normalizeField, values } from './fields.js';
import type { TransactionEvent } from './event.js';

// Local analysis only. Never copy a global ID onto a row reached through a bridge.
export function correlate(events: TransactionEvent[], store: EvidenceStore, requested: string, limits: Policy['limits']) {
  const budget = new Budget({version:1, defaultAction:'exclude', rules:[], freeText:'exclude', limits});
  const links = events.map(e => {
    const row = store.original(e.id)!;
    const records = store.parsed(e.id).flatMap(r => [r, object(r.event)]);
    const global: unknown[] = [e.globalTransactionId, row['x-global-transaction-id']];
    const common: unknown[] = [row.common_transaction_id, row['common-transaction-id']];
    let invalid = false;
    for (const r of records) {
      global.push(r['x-global-transaction-id']);
      common.push(r['common-transaction-id'], r.common_transaction_id, object(r.commonData).commonTransactionId);
      let h = r.request_http_headers;
      if (h == null || h === '') continue;
      try {
        if (typeof h === 'string') {
          budget.text(h);
          if (/^\s*[[{]/.test(h)) h = parseStructured(h, false, limits.maxDepth, limits.maxNodes);
        }
        const fields = headers(h,budget);
        global.push(fields['x-global-transaction-id']);
        common.push(fields['common-transaction-id']);
      } catch { invalid = true; }
    }
    const g = normalizeField(...global);
    const c = normalizeField(...common);
    const keys = [...values(c).map(v=>'common:'+v), ...values(e.aceTransactionId).map(v=>'ace:'+v)];
    const ambiguous = invalid || Array.isArray(c) || Array.isArray(e.aceTransactionId) ||
      e.source==='UNKNOWN' || keys.some(k=>!transactionAnalysisInput.shape.transaction_id.safeParse(k.slice(k.indexOf(':')+1)).success);
    e.globalTransactionId = g;
    e.correlationStatus = g === requested ? 'CONFIRMED' : g ? 'CONFLICT' : 'UNVERIFIED';
    return {e,keys,ambiguous};
  });
  // Propagate conflicting ownership first, including through common -> ACE bridges.
  const blocked = new Set<string>(), owned = new Set<string>();
  for (const {e,keys,ambiguous} of links)
    if (ambiguous || e.correlationStatus==='CONFLICT') keys.forEach(k=>blocked.add(k));
  for (const set of [blocked,owned]) {
    let size;
    do {
      size = set.size;
      for (const {e,keys} of links) {
        if (set===owned && keys.some(k=>blocked.has(k))) continue;
        if (keys.some(k=>set.has(k)) || (set===owned && e.correlationStatus==='CONFIRMED'))
          keys.forEach(k=>set.add(k));
      }
    } while (size!==set.size);
  }
  for (const {e,keys} of links)
    if (e.correlationStatus==='UNVERIFIED' && keys.some(k=>owned.has(k))) e.correlationStatus='CONFIRMED';
  return Array.from(owned,k=>k.slice(k.indexOf(':')+1));
}
