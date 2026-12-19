import { parseStructured } from '../sanitization/structured-json.js';
import type { SplunkRow } from '../splunk.js';

export const durationFields = ['latency_info', 'time_to_serve_request', 'processTime', 'duration_ms'] as const;
type LatencyRef = { eventId: string; field: typeof durationFields[number] };
export type Metadata = Record<string, unknown>;
export const object = (value: unknown): Metadata =>
  value && typeof value === 'object' && !Array.isArray(value) ? value as Metadata : {};

function bounded(text: string) {
  let depth = 0, quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted && c === '\\') { i++; continue; }
    if (c === '"') quoted = !quoted;
    if (quoted) continue;
    if ((c === '{' || c === '[') && ++depth > 32) return false;
    if (c === '}' || c === ']') depth--;
  }
  return true;
}

// Kept outside the serializable transaction. One original row per event.
export class EvidenceStore {
  #owner?: WeakRef<object>;
  // Only WP6 owns all parsed inputs. Legacy callers retain the existing mutable builder.
  seal() {
    if (!this.#owner) throw new Error('Unbound evidence');
    function freeze(value:unknown) {
      if (!value || typeof value!=='object' || Object.isFrozen(value)) return;
      for (const item of Object.values(value)) freeze(item);
      Object.freeze(value);
    }
    for (const values of [this.#rows,this.#parsed,this.#latency])
      for (const value of values.values()) freeze(value);
    Object.freeze(this);
  }
  bind(context: object) {
    if (this.#owner) throw new Error('Already bound');
    this.#owner = new WeakRef(context);
  }
  belongsTo(context: object) { return this.#owner?.deref() === context; }
  #rows = new Map<string, SplunkRow>();
  #parsed = new Map<string, Metadata[]>();
  // Parsing is independent of transport size. Oversized values remain available as original evidence.
  #remaining = 1048576;
  #latency = new Map<string, readonly unknown[]>();
  retainLatency(eventId: string, field: LatencyRef['field'], originals: unknown[]): LatencyRef {
    if (Object.isFrozen(this)) throw new Error('Sealed evidence');
    this.#latency.set(eventId + ':' + field, originals);
    return { eventId, field };
  }
  latency(ref: LatencyRef) { return this.#latency.get(ref.eventId + ':' + ref.field); }

  original(id: string) { return this.#rows.get(id); }
  parsed(id: string): readonly Metadata[] { return this.#parsed.get(id) ?? []; }

  add(id: string, row: SplunkRow, warn: (code: string) => void) {
    if (Object.isFrozen(this)) throw new Error('Sealed evidence');
    this.#rows.set(id, row);
    const parsed: Metadata[] = [];
    this.#parsed.set(id, parsed);
    const raw = row._raw;
    const parts = typeof raw === 'string' ? [raw] : raw ?? [];
    if (parts.length > 32) { warn('RAW_LIMIT'); return parsed; }
    for (const text of parts) {
      const size = Buffer.byteLength(text);
      if (size > 262144 || size > this.#remaining || !bounded(text)) { warn('RAW_LIMIT'); continue; }
      this.#remaining -= size;
      try {
        const value = parseStructured(text, false, 32, 262144);
        if (!value || typeof value !== 'object' || Array.isArray(value)) warn('OPAQUE_RAW');
        else parsed.push(object(value));
      } catch { warn('OPAQUE_RAW'); }
    }
    return parsed;
  }
}
