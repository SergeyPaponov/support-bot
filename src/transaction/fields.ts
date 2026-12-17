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

type StatusSource = 'status' | 'status_code' | 'raw_status_code' | 'returnCode' | 'raw_return_code';
export function observeStatuses(fields: Record<StatusSource, Field>) {
  const providerReturnCodes = normalizeField(fields.returnCode, fields.raw_return_code);
  const explicitValues = new Set(values(normalizeField(fields.status_code, fields.raw_status_code)));
  const observations = (Object.keys(fields) as StatusSource[]).flatMap(field => {
    const original = fields[field];
    if (!original) return [];
    const provider = field === 'returnCode' || field === 'raw_return_code';
    // Don't count the projected alias as a second independent observation.
    const derived = field === 'status' && (providerReturnCodes !== undefined || fields.raw_status_code !== undefined ||
      values(original).every(value => explicitValues.has(value)));
    const semantics = field.startsWith('raw_') ? 'REGEX' as const : provider ? 'PROVIDER' as const : derived ? 'DERIVED' as const : 'HTTP' as const;
    const parsed = httpStatus(original);
    return [{ field, original, semantics, ...parsed, httpStatus: semantics === 'HTTP' ? parsed.httpStatus : undefined }];
  });
  const supported = observations.filter(o => o.semantics === 'HTTP');
  const http = httpStatus(normalizeField(...supported.map(o => o.original)));
  const statusCandidates = [...new Set(observations.flatMap(o => o.statusCandidates))];
  const certainty = http.httpStatus !== undefined ? 'CONFIRMED' : http.statusCandidates.length > 1 ?
    'AMBIGUOUS' : statusCandidates.length ? 'CANDIDATE' : 'UNKNOWN';
  return { ...http, statusCandidates, statusObservations: observations, providerReturnCodes, statusCertainty: certainty };
}
