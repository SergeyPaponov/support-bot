import { SaxesParser } from 'saxes';
import { z } from 'zod';
import { parseStructured } from './structured-json.js';
import type { Policy } from './policy.js';

const limit = (max: number, fallback = max) => z.number().int().positive().max(max).default(fallback);
const settings = z.object({
  inputBytes: limit(5242880, 1048576), outputBytes: limit(160000, 128000),
  registryEntries: limit(4096, 512), registryBytes: limit(524288, 65536), valueBytes: limit(32768, 16384),
  parses: limit(4096, 512), work: limit(50000000, 8000000),
  layers: limit(6, 3), mappings: limit(1024, 256), collection: limit(1024, 256),
  depth: limit(24, 12), nodes: limit(20000, 12000), chars: limit(16384, 4096),
}).strict();
export type Limits = z.input<typeof settings>;
export class Exhausted extends RangeError {}
export class Budget {
  exhausted = false;
  operations = 0;
  parses = 0;
  stop(): never { this.exhausted = true; throw new Exhausted(); }
  charge(n = 1) {
    if (this.exhausted || (this.operations += n) > this.limits.work) this.stop();
  }
  parse() {
    this.charge();
    if (++this.parses > this.limits.parses) this.stop();
  }
  input(s: string) {
    this.charge(s.length);
    if ((this.bytes += Buffer.byteLength(s)) > this.limits.inputBytes) this.stop();
  }
  readonly limits;
  readonly namespaces = new Set<string>();
  nodes = 0;
  bytes = 0;
  constructor(policy: Policy, options: Limits = {}) {
    this.limits = settings.parse(options);
    for (const rule of policy.transactionRules ?? []) {
      for (const match of rule.path.matchAll(/\{([^}]+)\}/g)) this.namespaces.add(match[1]!);
    }
    this.limits.depth = Math.min(policy.limits.maxDepth, this.limits.depth);
    this.limits.nodes = Math.min(policy.limits.maxNodes, this.limits.nodes);
    this.limits.chars = Math.min(policy.limits.maxFieldChars, this.limits.chars);
  }
  node(depth: number, count = 1) {
    this.charge(count);
    if ((this.nodes += count) > this.limits.nodes) this.stop();
    if (depth > this.limits.depth) throw new RangeError();
  }
  collection(n: number) { if (n > this.limits.collection) throw new RangeError(); }
  text(s: string) {
    this.input(s);
    if (s.length > this.limits.chars) throw new RangeError();
  }
}
type Dict = Record<string, unknown>;
function dict(): Dict { return Object.create(null); }
function append(target: Dict, name: string, value: unknown, budget: Budget) {
  if (['__proto__','constructor','prototype'].includes(name.toLowerCase())) throw new SyntaxError();
  const previous = target[name];
  if (previous === undefined) target[name] = value;
  else {
    const list = Array.isArray(previous) ? previous : [previous];
    budget.collection(list.push(value));
    target[name] = list;
  }
}

export function xmlDocument(text: string, budget: Budget, depth: number, mode: 'internal'|'disclosure' = 'disclosure') {
  const parser = new SaxesParser({ xmlns: true });
  const root = dict();
  const stack: { name: string; children: Dict; text: string }[] = [];
  let attributes = 0;
  function qualified(uri: string, local: string) {
    if (!uri) return local;
    const identity = encodeURIComponent(uri);
    if (identity.length>160 || !/^[A-Za-z0-9_.%~-]+$/.test(identity) ||
        (mode==='disclosure' && !budget.namespaces.has(identity)) || uri === 'http://www.w3.org/2001/XInclude') throw new SyntaxError();
    return '{' + identity + '}' + local;
  }
  parser.on('doctype', () => { throw new SyntaxError(); });
  parser.on('error', () => { throw new SyntaxError(); });
  parser.on('opentag', tag => {
    budget.node(depth + stack.length + 1);
    if (tag.local.toLowerCase() === 'xinclude') throw new SyntaxError();
    const children = dict();
    for (const attr of Object.values(tag.attributes)) {
      if (++attributes > 64) throw new RangeError();
      if (attr.prefix === 'xmlns' || attr.name === 'xmlns') continue;
      children['@' + qualified(attr.uri, attr.local)] = attr.value;
    }
    stack.push({ name: qualified(tag.uri, tag.local), children, text: '' });
  });
  function content(value: string) {
    const current = stack.at(-1);
    if (!current) return;
    current.text += value;
    if (current.text.length > budget.limits.chars) throw new RangeError();
  }
  parser.on('text', content);
  parser.on('cdata', content);
  parser.on('closetag', () => {
    const { name, children, text } = stack.pop()!;
    const nested = Object.keys(children).length > 0;
    if (nested && text.trim()) children['#text'] = text;
    append(stack.at(-1)?.children ?? root, name, nested ? children : text, budget);
  });
  parser.write(text).close();
  return root;
}

export function headers(input: unknown, budget: Budget) {
  budget.parse();
  const result = dict();
  function add(name: unknown, value: unknown) {
    budget.node(0);
    if (typeof name !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(name) ||
        typeof value !== 'string' || /[\x00-\x1f\x7f]/.test(value)) throw new SyntaxError();
    append(result, name.toLowerCase(), value.trim(), budget);
  }
  if (typeof input === 'string') {
    const lines = input.split(/\r?\n/);
    budget.collection(lines.length);
    for (const line of lines) {
      const colon = line.indexOf(':');
      if (colon < 1) throw new SyntaxError();
      add(line.slice(0, colon), line.slice(colon + 1));
    }
  } else if (Array.isArray(input)) {
    budget.collection(input.length);
    for (const entry of input) {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) throw new SyntaxError();
      const keys = Object.keys(entry);
      if (keys.length === 1 && !/^(name|value)$/i.test(keys[0]!)) add(keys[0], entry[keys[0]!]);
      else if (keys.length === 2 && keys.includes('name') && keys.includes('value')) add(entry.name, entry.value);
      else throw new SyntaxError();
    }
  } else if (input && typeof input === 'object') {
    const entries = Object.entries(input);
    budget.collection(entries.length);
    for (const [k, v] of entries) {
      const list = Array.isArray(v) ? v : [v];
      budget.collection(list.length);
      for (const item of list) add(k, item);
    }
  } else throw new SyntaxError();
  return result;
}

export function uri(text: string, budget: Budget, credential?: (value: string) => void) {
  if (!text || /[\x00-\x20\\]/.test(text) || text.startsWith('//') ||
      (/^[^/?#]*:/.test(text) && !/^https?:\/\//i.test(text)) ||
      /(?:^|\/)(?:\.|%2e){1,2}(?:[/?#]|$)/i.test(text)) throw new SyntaxError();
  decodeURIComponent(text); // Reject malformed UTF-8 before WHATWG replacement.
  const url = new URL(text, 'https://invalid.invalid/');
  if (url.username) credential?.(decodeURIComponent(url.username));
  if (url.password) credential?.(decodeURIComponent(url.password));
  const segments = dict(), query = dict();
  function check(s: string) {
    if (/[\x00-\x1f%\\/]/.test(s)) throw new SyntaxError();
    return s;
  }
  const parts = url.pathname.slice(1).split('/');
  budget.collection(parts.length);
  parts.forEach((s, i) => { segments['s' + i] = check(decodeURIComponent(s)); });
  budget.collection(url.searchParams.size);
  for (const [key, value] of url.searchParams) append(query, check(key), check(value), budget);
  return { segments, query };
}

export const formats = ['json','restricted','xml','headers','uri','metadata','latency'] as const;
export type Format = typeof formats[number];
export function decode(text: string, format: string, budget: Budget, depth: number, credential?: (value: string) => void): [unknown, Format] {
  budget.parse();
  const s = text.trim();
  if (format === 'uri') return [uri(s, budget, credential), 'uri'];
  if (format === 'xml' || (format === 'auto' && s.startsWith('<'))) return [xmlDocument(s, budget, depth), 'xml'];
  if (format === 'headers' && !/^[{["]/.test(s)) return [headers(text, budget), 'headers'];
  if (!/^[{["]/.test(s)) throw new TypeError();
  const restricted = format === 'auto' && /^[{[]\s*'/.test(s);
  return [parseStructured(s, restricted, budget.limits.depth - depth, budget.limits.chars),
    restricted ? 'restricted' : 'json'];
}
