import { z } from 'zod';

export type Field = string | string[] | undefined;
export function normalizeField(...inputs: unknown[]): Field {
  const unique = new Set<string>();
  for (const input of inputs) {
    for (const value of Array.isArray(input) ? input : [input]) {
      if (typeof value === 'string' && value !== '' || typeof value === 'number' && Number.isFinite(value))
        unique.add(String(value));
    }
  }
  return unique.size > 1 ? [...unique] : unique.values().next().value;
}
export const values = (v: Field) => typeof v === 'string' ? [v] : v ?? [];
export const single = (v: Field) => typeof v === 'string' ? v : undefined;

export function httpStatus(field: Field) {
  const matches = values(field).map(v => /^([1-5]\d\d)(?:\s+(.+))?$/.exec(v.trim()));
  const candidates = [...new Set(matches.flatMap(m => m ? [Number(m[1])] : []))];
  const valid = matches.every(Boolean);
  return {
    statusCandidates: candidates,
    httpStatus: valid && candidates.length === 1 ? candidates[0] : undefined,
    statusDescription: normalizeField(matches.map(m => m?.[2])),
    invalidStatus: !valid,
  };
}

const iso = z.string().datetime({ offset: true, precision: null });
export function utc(field: Field): string | undefined {
  const text = single(field);
  if (!text) return;
  // Epoch seconds or 13-digit milliseconds. Retain sub-millisecond precision for sorting.
  const epoch = /^(\d{1,10}|\d{13})(?:\.(\d{1,9}))?$/.exec(text);
  if (epoch) {
    const digits = epoch[1]!;
    const seconds = digits.length === 13 ? digits.slice(0, -3) : digits;
    const fraction = (digits.length === 13 ? digits.slice(-3) : '') + (epoch[2] ?? '');
    if (fraction.length > 9) return;
    return new Date(Number(seconds) * 1000).toISOString().slice(0, 20) + fraction.padEnd(9, '0') + 'Z';
  }
  if (!iso.safeParse(text).success || !Number.isFinite(Date.parse(text))) return;
  const fraction = /\.(\d+)/.exec(text)?.[1] ?? '';
  if (fraction.length > 9) return;
  return new Date(text).toISOString().slice(0, 20) + fraction.padEnd(9, '0') + 'Z';
}
