import { splunkIndex, byteLimit, eventLimit } from './splunk-search.js';
import { z } from 'zod';
import { loggingConfigSchema } from './observability/config.js';

const endpoint = z.string().url().superRefine((value, ctx) => {
  const url = new URL(value.replaceAll('{apiId}', 'api'));
  if (url.username || url.password || url.hash ||
      (url.protocol !== 'https:' && !(url.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname))))
    ctx.addIssue({ code: 'custom', message: 'Use HTTPS without URL credentials, or HTTP on loopback for local tests' });
});
const credential = z.string().min(1).refine(value => value.trim().length > 0, 'Must not be blank');
const tokenSeconds = (minimum: number) => z.preprocess(value =>
  typeof value === 'string' && !value.trim() ? NaN : value,
  z.coerce.number().int().min(minimum).max(2147483647));
const draftSpecFields = ['{org}', '{draft-api-name}', '{draft-api-version}'];
export const isDraftSpecTemplate = (value: string) => /\{draft-api-(?:name|version)\}|\/drafts\/draft-apis\//.test(value);
const specEndpoint = endpoint.refine(value => {
  if (!isDraftSpecTemplate(value)) return value.includes('{apiId}');
  if (!draftSpecFields.every(field => value.includes(field))) return false;
  const placeholders = [...value.matchAll(/\{[^{}]+\}/g)].map(match => match[0]);
  const url = new URL(value);
  return placeholders.every(field => draftSpecFields.includes(field)) &&
    !/[{}]/.test(url.origin) && !/[{}]/.test(url.search);
}, 'Use {org}, {draft-api-name}, {draft-api-version} in the draft document path, or {apiId} for a legacy document template');
const connectorFields = { org: 'LLM_ORG', catalog: 'LLM_CATALOG', connector_id: 'LLM_CONNECTOR_ID' } as const;
const connectorEndpoint = endpoint.refine(value => {
  if (/[{}]/.test(value.replace(/\{[^{}]+\}/g, ''))) return false;
  const placeholders = [...value.matchAll(/\{([^{}]+)\}/g)].map(match => match[1]!);
  if (!placeholders.length) return true;
  const url = new URL(value);
  return Object.keys(connectorFields).every(key => placeholders.includes(key)) &&
    placeholders.every(key => Object.hasOwn(connectorFields, key)) &&
    !/[{}]/.test(url.origin) && !/[{}]/.test(url.search);
}, 'Use {org}, {catalog}, {connector_id} only in the connector URL path, or a fully configured URL');
const connectorId = z.string().regex(/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,199}$/).optional();
const optionalSetting = <T extends z.ZodTypeAny>(schema: T) =>
  z.preprocess(value => value === '' ? undefined : value, schema.optional());
const splunkTime = z.string().regex(/^[a-zA-Z0-9@+.:_-]{1,80}$/);
export const splunkSettings = z.object({
  SPLUNK_HOSTNAME: endpoint.refine(value => /^https?:\/\/[^/?#@\\\s{}]+\/?$/.test(value), 'Expected a Splunk origin'),
  SPLUNK_TOKEN: z.string().regex(/^[A-Za-z0-9._~+\/-]+=*$/),
  SPLUNK_INDEX_APIC: splunkIndex,
  SPLUNK_INDEX_ACE: splunkIndex,
  SPLUNK_MAX_RESPONSE_BYTES: z.preprocess(v => typeof v === 'string' ? Number(v) : v, byteLimit),
  SPLUNK_MAX_EVENTS: z.preprocess(v => typeof v === 'string' ? Number(v) : v, eventLimit),
  SPLUNK_ET: splunkTime.default('-14d'),
  SPLUNK_LT: splunkTime.default('now'),
});
const configSchema = z.object({
  ...splunkSettings.shape,
  SPLUNK_HOSTNAME: optionalSetting(splunkSettings.shape.SPLUNK_HOSTNAME),
  SPLUNK_CA_FILE: optionalSetting(z.string().trim().min(1)),
  SPLUNK_TOKEN: optionalSetting(splunkSettings.shape.SPLUNK_TOKEN),
  SPLUNK_INDEX_APIC: optionalSetting(splunkIndex),
  SPLUNK_INDEX_ACE: optionalSetting(splunkIndex),
  HOST: z.string().default('127.0.0.1'),
  PORT: z.coerce.number().int().min(0).max(65535).default(3000),
  SERVER_API_KEY: z.string().min(24),
  APIC_PLATFORM_URL: endpoint.refine(value => {
    const url = new URL(value);
    return url.pathname === '/' && !url.search;
  }, 'Use the Platform API origin without /api or query parameters'),
  APIC_ANALYTICS_SERVICE: z.string().regex(/^[A-Za-z0-9_-]+$/),
  APIC_ORG: z.string().regex(/^[A-Za-z0-9_-]+$/),
  APIC_CATALOG: z.string().regex(/^[A-Za-z0-9_-]+$/),
  APIC_TRANSACTION_FIELD: z.enum(['global_transaction_id', 'transaction_id']).default('global_transaction_id'),
  APIC_SPEC_URL_TEMPLATE: specEndpoint,
  APIC_API_LIST_URL_TEMPLATE: endpoint.refine(value => value.includes('{apiName}'), 'Include {apiName} in the API list URL').optional(),
  APIC_TOKEN_URL: endpoint.refine(value => {
    const url = new URL(value);
    return url.protocol === 'https:' && !url.search && !/[{}]/.test(value);
  }, 'Use a full HTTPS token endpoint without query parameters or placeholders'),
  APIC_TOKEN_USERNAME: credential,
  APIC_TOKEN_PASSWORD: credential,
  APIC_TOKEN_REALM: credential,
  APIC_TOKEN_CLIENT_ID: credential,
  APIC_TOKEN_CLIENT_SECRET: credential,
  APIC_TOKEN_TTL_SECONDS: tokenSeconds(1).default(28800),
  APIC_TOKEN_EXPIRY_BUFFER_SECONDS: tokenSeconds(0).default(300),
  LLM_URL: connectorEndpoint,
  LLM_ORG: connectorId,
  LLM_CATALOG: connectorId,
  LLM_CONNECTOR_ID: connectorId,
  LLM_API_KEY: z.string().min(1),
  LLM_MODE: z.enum(['disabled','test']).default('disabled'),
  LLM_TEST_DISCLOSURE: optionalSetting(z.string().max(8192)),
  LLM_TIMEOUT_MS: z.coerce.number().int().min(100).max(120000).default(60000),
  LLM_MAX_RESPONSE_MB: z.coerce.number().positive().max(2).optional(),
  UPSTREAM_TIMEOUT_MS: z.coerce.number().int().min(100).max(120000).default(20000),
  MAX_CONCURRENT_ANALYSES: z.coerce.number().int().min(1).max(50).default(4),
  SHUTDOWN_TIMEOUT_MS: z.coerce.number().int().min(1).max(2147483647).default(90000),
  DATA_POLICY_FILE: z.string().min(1).optional(),
}).merge(loggingConfigSchema).superRefine((config, ctx) => {
  for (const [placeholder, key] of Object.entries(connectorFields)) {
    if (config.LLM_URL.includes('{' + placeholder + '}') && !config[key]) {
      ctx.addIssue({ code: 'custom', path: [key], message: 'Required by LLM_URL template' });
    }
  }
});
export type Config = z.infer<typeof configSchema>;
const credentialKeys = ['SPLUNK_TOKEN', 'SERVER_API_KEY', 'LLM_API_KEY', 'APIC_TOKEN_USERNAME', 'APIC_TOKEN_PASSWORD',
  'APIC_TOKEN_REALM', 'APIC_TOKEN_CLIENT_ID', 'APIC_TOKEN_CLIENT_SECRET'] as const;
export function configuredSecrets(config: Partial<Record<typeof credentialKeys[number], string | undefined>>) {
  return credentialKeys.map(key => config[key]).filter((value): value is string => !!value);
}
export function readConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const mib = env.LLM_MAX_RESPONSE_MB;
  const bytes = mib === undefined ? undefined : Number(mib) * 1048576;
  if (bytes !== undefined && (!Number.isSafeInteger(bytes) ||
      (env.LLM_MAX_RESPONSE_BYTES !== undefined && Number(env.LLM_MAX_RESPONSE_BYTES) !== bytes)))
    throw new Error('Invalid configuration: inconsistent LLM response limits');
  const result = configSchema.safeParse(bytes === undefined ? env : {...env, LLM_MAX_RESPONSE_BYTES:bytes});
  if (!result.success) throw new Error('Invalid configuration: ' + result.error.issues.map(i => `${i.path.join('.')}: ${i.message}`).join('; '));
  return result.data;
}
