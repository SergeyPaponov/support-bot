import { z } from 'zod';
import { credentialField } from '../credentials.js';

const parameter = z.discriminatedUnion('action', [
  z.object({ name: z.string(), action: z.literal('redact') }).strict(),
  z.object({ name: z.string(), action: z.literal('pseudonymize'), namespace: z.enum(['ACCOUNT','CUSTOMER']) }).strict(),
  z.object({ name: z.string(), action: z.literal('allow'),
    values: z.array(z.string().regex(/^[A-Z0-9][A-Z0-9_-]{0,31}$/)).min(1).max(16) }).strict(),
]);
export const templateFields = {
  templateId: z.string().regex(/^[A-Z][A-Z0-9_]{0,47}$/),
  template: z.string().min(1).max(256),
  parameters: z.array(parameter).max(4),
};
const templateSchema = z.object(templateFields);
export type Template = z.infer<typeof templateSchema>;

// One template per path. Tokens are space-delimited, so parsing never needs backtracking.
export function validTemplate(rule: Template) {
  const names: string[] = [];
  let literal = false;
  for (const word of rule.template.split(' ')) {
    const match = /^\{([a-zA-Z][a-zA-Z0-9_]{0,31})\}$/.exec(word);
    if (match) names.push(match[1]!);
    else if (/^[a-zA-Z0-9][a-zA-Z0-9.,:_-]{0,63}$/.test(word)) literal = true;
    else return false;
  }
  return literal && new Set(names).size === names.length && names.length === rule.parameters.length &&
    rule.parameters.every((p,i) => p.name === names[i] && (!credentialField(p.name) || p.action === 'redact'));
}

export function matchTemplate(rule: Template, text: string) {
  const words = text.split(' '), pattern = rule.template.split(' ');
  if (words.length !== pattern.length) return;
  const captures: string[] = [];
  for (const [i, token] of pattern.entries()) {
    const value = words[i]!;
    if (!token.startsWith('{')) {
      if (token !== value) return;
      continue;
    }
    const p = rule.parameters[captures.length]!;
    if (!/^[a-zA-Z0-9_.:-]{1,64}$/.test(value) ||
        (p.action === 'allow' && !p.values.includes(value)) ||
        (p.action === 'pseudonymize' && !/^[a-zA-Z0-9_-]{1,40}$/.test(value))) return;
    captures.push(p.action === 'allow' ? p.values[p.values.indexOf(value)]! : value);
  }
  return captures;
}

export function renderTemplate(rule: Template, parameters: string[]) {
  let index = 0;
  return rule.template.split(' ').map(word => word.startsWith('{') ? parameters[index++] : word).join(' ');
}
