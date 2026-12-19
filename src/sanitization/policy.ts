import { credentialField, normalizedKey } from '../credentials.js';
import { templateFields, validTemplate } from './templates.js';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { parseStructured } from './structured-json.js';
import { z } from 'zod';

const shape = z.object({
  length: z.boolean().default(false), categories: z.boolean().default(false),
  positions: z.boolean().default(false), separators: z.array(z.string().length(1)).max(16).default([]),
  numericFormat: z.boolean().default(false), correlate: z.boolean().default(false),
}).strict();
const pathSchema = z.string().max(512).refine(s => s.startsWith('/') && !/~(?![01])/.test(s), 'Expected a JSON Pointer path, with optional * or ** segments');
// Only literals can release data. Wildcards are reserved for terminal denials.
const transactionPath = z.string().max(256).regex(/^\/(raw|metadata|latency)(?:\/(?:(?:#|@?(?:\{[A-Za-z0-9_.%~-]{1,160}\})?)[A-Za-z][A-Za-z0-9_.-]{0,63}|\[\]|\*\*?))*$/);
export const evidenceFormat = z.enum(['json','restricted','xml','headers','uri','metadata','latency']);
const transactionRule = z.discriminatedUnion('action', [
  z.object({ path: transactionPath, action: z.literal('exclude') }).strict(),
  z.object({ path: transactionPath, action: z.literal('redact') }).strict(),
  z.object({ path: transactionPath, format: evidenceFormat, action: z.literal('pseudonymize'),
    namespace: z.enum(['CUSTOMER','ACCOUNT','PERSON','TRANSACTION','REFERENCE']) }).strict(),
  z.object({ path: transactionPath, action: z.literal('sanitize_nested'),
    source: evidenceFormat.optional(), format: z.enum(['auto','json','xml','headers','uri','structure']).default('auto') }).strict(),
  z.object({ path: transactionPath, format: evidenceFormat, action: z.literal('sanitize_template'), ...templateFields }).strict(),
  z.object({ path: transactionPath, format: evidenceFormat, action: z.literal('allow'),
    values: z.array(z.union([z.string().min(1).max(96).regex(/^[A-Za-z0-9][A-Za-z0-9 ._+;=,:\/-]*$/),
      z.number().int().safe(), z.boolean(), z.null()])).min(1).max(64) }).strict(),
]);
export type TransactionRule = z.infer<typeof transactionRule>;
export const policySchema = z.object({
  version: z.literal(1), defaultAction: z.literal('exclude'),
  limits: z.object({
    maxFieldChars: z.number().int().min(16).max(16384), maxDepth: z.number().int().min(2).max(24),
    maxNodes: z.number().int().min(100).max(20000), maxFindings: z.number().int().min(1).max(500),
    maxPatternChars: z.number().int().min(1).max(1024), regexTimeoutMs: z.number().int().min(10).max(500),
  }).strict(),
  reviewOnly: z.literal('SYNTHETIC_NOT_APPROVED_FOR_PRODUCTION').optional(),
  transactionRules: z.array(transactionRule).max(128).optional(),
  freeText: z.enum(['classify', 'exclude']),
  rules: z.array(z.object({
    path: pathSchema, action: z.enum(['allow', 'redact', 'exclude', 'shape_and_validate', 'sanitize_nested']),
    shape: shape.optional(), values: z.array(z.union([z.string().max(128), z.number(), z.boolean()])).max(100).optional(),
  }).strict()).max(256),
}).strict().superRefine((p, ctx) => {
  const paths = new Set<string>();
  const ids = new Set<string>();
  for (const r of p.transactionRules ?? []) {
    if (r.action === 'sanitize_template') {
      if (!validTemplate(r) || ids.has(r.templateId))
        ctx.addIssue({ code: 'custom', message: 'Invalid or ambiguous template' });
      ids.add(r.templateId);
    }
    const key = r.path.toLowerCase();
    if (paths.has(key) || /\/(constructor|prototype|__proto__)(\/|$)/.test(key) ||
        (key.includes('*') && r.action !== 'redact' && r.action !== 'exclude'))
      ctx.addIssue({ code: 'custom', message: 'Unsafe or duplicate transaction rule' });
    paths.add(key);
  }
  paths.clear();
  for (const r of p.rules) {
    const key = r.path.toLowerCase();
    if (paths.has(key)) ctx.addIssue({ code: 'custom', message: 'Duplicate rule path' });
    paths.add(key);
    if (r.shape && r.action !== 'shape_and_validate') ctx.addIssue({ code: 'custom', message: 'shape requires shape_and_validate' });
    if (r.shape?.separators.some(c => /[\p{L}\p{N}\s]/u.test(c))) ctx.addIssue({ code: 'custom', message: 'Separators must be punctuation or symbols' });
  }
});
export type Policy = z.infer<typeof policySchema>;
export type ShapeOptions = z.infer<typeof shape>;
export const minimalShape: ShapeOptions = shape.parse({});
export const pointerPart = (s: string) => s.replaceAll('~', '~0').replaceAll('/', '~1');
export const childPath = (path: string, key: string) => `${path}/${pointerPart(key)}`;
// Retain the legacy Analytics deny floor even for non-standard composite names.
export const mandatoryKey = (key: string) => credentialField(key) ||
  /authorization|cookie|password|passwd|secret|token|apikey|privatekey|credential/.test(normalizedKey(key));
export const protectedKey = (key: string) => mandatoryKey(key) || /account|iban|customer|email|phone|card|address|identifier|id$|number$|name|birth|ssn|passport|^pan$|^dob$/i.test(key);
export const freeTextKey = (key: string) => /^(message|msg|error_message|error_description|description|stack|_raw)$/i.test(key);

function matches(pattern: string[], path: string[], i = 0, j = 0, memo = new Map<string, boolean>()): boolean {
  const key = `${i}:${j}`;
  if (memo.has(key)) return memo.get(key)!;
  if (i === pattern.length) return j === path.length;
  const result = pattern[i] === '**' ? matches(pattern, path, i + 1, j, memo) || (j < path.length && matches(pattern, path, i, j + 1, memo)) : j < path.length && (pattern[i] === '*' || pattern[i] === path[j]) && matches(pattern, path, i + 1, j + 1, memo);
  memo.set(key, result); return result;
}
export function ruleFor(policy: Policy, path: string) {
  const parts = path.toLowerCase().split('/').slice(1);
  // More literal segments, then fewer **/* segments, then longer path; first declared breaks ties.
  return policy.rules.map((rule, index) => {
    const segments = rule.path.toLowerCase().split('/').slice(1);
    const literals = segments.filter(s => s !== '*' && s !== '**').length;
    return { rule, index, segments, literals, stars: segments.filter(s => s === '**').length * 2 + segments.filter(s => s === '*').length };
  }).filter(r => matches(r.segments, parts)).sort((a,b) => b.literals - a.literals || a.stars - b.stars || b.segments.length - a.segments.length || a.index - b.index)[0]?.rule;
}
export function loadPolicy(filename?: string): Policy {
  // Both source (tsx) and compiled modules resolve the repository-level default.
  const built = fileURLToPath(new URL(import.meta.url)).includes('/dist/');
  const defaultFile = new URL(built ? '../../../config/sanitization-policy.json' : '../../config/sanitization-policy.json', import.meta.url);
  try {
    const text = readFileSync(filename ?? defaultFile, 'utf8');
    if (Buffer.byteLength(text) > 128000) throw new Error();
    return validatePolicy(parseStructured(text));
  } catch { throw new Error('Invalid or unreadable sanitization policy'); }
}

export function transactionRuleFor(policy: Policy, path: string): TransactionRule | undefined {
  const parts = path.toLowerCase().split('/').slice(1);
  // /raw corresponds to an existing log's data. Legacy terminal restrictions still win.
  if (parts[0] === 'raw') {
    const legacy = ['logs','0','data', ...parts.slice(1).map(part => part === '[]' ? '0' : part)];
    for (const rule of policy.rules) {
      if ((rule.action === 'redact' || rule.action === 'exclude') &&
          matches(rule.path.toLowerCase().split('/').slice(1).map(k => /^\d+$/.test(k) ? '0' : k), legacy)) return { path, action: rule.action };
    }
  }
  let selected: TransactionRule | undefined;
  for (const rule of policy.transactionRules ?? []) {
    if (rule.action === 'exclude' || rule.action === 'redact') {
      if (!matches(rule.path.toLowerCase().split('/').slice(1), parts)) continue;
      if (rule.action === 'exclude') return rule;
      selected = rule;
    } else if (!selected && (path === rule.path ||
        (rule.format === 'headers' && path.toLowerCase() === rule.path.toLowerCase()))) selected = rule;
  }
  return selected;
}

export function sourceFormat(path: string) {
  return path.startsWith('/metadata') ? 'metadata' : path.startsWith('/latency') ? 'latency' : 'json';
}

export function acceptsTransition(rule: Extract<TransactionRule,{action:'sanitize_nested'}>,
  source: z.infer<typeof evidenceFormat>, target: z.infer<typeof evidenceFormat>) {
  if ((rule.source ?? sourceFormat(rule.path)) !== source) return false;
  if (rule.format === 'structure') return target === source;
  if (rule.format === 'auto') return target === source || ['json','restricted','xml'].includes(target);
  return rule.format === target;
}

// Bound collections before Zod allocates per-element validation issues.
export function validatePolicy(input: unknown): Policy {
  const p = input as Policy;
  if (p.rules.length > 256 || p.rules.some(r => (r.values?.length ?? 0) > 100) ||
      (p.transactionRules?.length ?? 0) > 128 || p.transactionRules?.some(r =>
        (r.action === 'allow' && r.values.length > 64) ||
        (r.action === 'sanitize_template' && (r.parameters.length > 4 ||
          r.parameters.some(param => param.action === 'allow' && param.values.length > 16)))))
    throw new RangeError();
  return policySchema.parse(input);
}

export function transactionPolicyReadiness(input: unknown): 'INVALID' | 'NOT_CONFIGURED' | 'CONFIGURED' {
  try {
    const p = validatePolicy(input);
    for (const r of p.transactionRules ?? []) {
      if (r.action === 'exclude' || r.action === 'redact' || r.action === 'sanitize_nested') continue;
      const segments = r.path.slice(1).split('/');
      if (segments.length < 2 || segments.some(credentialField) || transactionRuleFor(p, r.path) !== r) continue;
      let target = r.format;
      for (let i = segments.length - 1; i > 0; i--) {
        const parent = transactionRuleFor(p, '/' + segments.slice(0,i).join('/'));
        if (parent?.action !== 'sanitize_nested') break;
        const source = parent.source ?? sourceFormat(parent.path);
        if (!acceptsTransition(parent,source,target)) break;
        if (i === 1 && source === sourceFormat(r.path)) return 'CONFIGURED';
        target = source;
      }
    }
    return 'NOT_CONFIGURED';
  } catch { return 'INVALID'; }
}
