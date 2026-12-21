import { X509Certificate } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import { splunkIndex, byteLimit, eventLimit } from './splunk-search.js';
import { ServiceError } from './contracts.js';
import { z } from 'zod';
import { loggingConfigSchema } from './observability/config.js';

const endpoint = z.string().url().superRefine((value, ctx) => {
  if (!URL.canParse(value) || /[\\\s#]/.test(value) || !/^https?:\/\/[^/@?#]+(?:\/|$)/.test(value) || value.includes('?')) {
    ctx.addIssue({code:'custom',message:'Invalid service endpoint'});
    return;
  }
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
  if (!URL.canParse(value)) return false;
  const url = new URL(value);
  return placeholders.every(field => draftSpecFields.includes(field)) &&
    !/[{}]/.test(url.origin) && !/[{}]/.test(url.search);
}, 'Use {org}, {draft-api-name}, {draft-api-version} in the draft document path, or {apiId} for a legacy document template');
const connectorFields = { org: 'LLM_ORG', catalog: 'LLM_CATALOG', connector_id: 'LLM_CONNECTOR_ID' } as const;
const connectorEndpoint = endpoint.refine(value => {
  if (/[{}]/.test(value.replace(/\{[^{}]+\}/g, ''))) return false;
  const placeholders = [...value.matchAll(/\{([^{}]+)\}/g)].map(match => match[1]!);
  if (!placeholders.length) return true;
  if (!URL.canParse(value)) return false;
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
  SPLUNK_TLS_VERIFY: z.enum(['true','false']).default('true').transform(value=>value==='true'),
  SPLUNK_CA_FILE: optionalSetting(z.string().trim().min(1)),
  SPLUNK_TOKEN: optionalSetting(splunkSettings.shape.SPLUNK_TOKEN),
  SPLUNK_INDEX_APIC: optionalSetting(splunkIndex),
  SPLUNK_INDEX_ACE: optionalSetting(splunkIndex),
  APP_ENV: z.enum(['local','debug','dev','test','prod']).default('local'),
  APIC_PAGE_SIZE: z.coerce.number().int().min(10).max(100).default(100),
  HOST: z.string().min(1).max(253).regex(/^[a-zA-Z0-9_.:-]+$/).default('127.0.0.1'),
  PORT: z.coerce.number().int().min(0).max(65535).default(3000),
  SERVER_API_KEY: z.string().min(24).refine(v=>v.trim()===v),
  APIC_PLATFORM_URL: endpoint.refine(value => {
    if (!URL.canParse(value)) return false;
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
    if (!URL.canParse(value)) return false;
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
  LLM_URL: z.union([connectorEndpoint,z.literal('')]).default(''),
  LLM_ALLOWED_URL: optionalSetting(endpoint.refine(v=>v.startsWith('https://') && !/[{}]/.test(v))),
  LLM_ORG: connectorId,
  LLM_CATALOG: connectorId,
  LLM_CONNECTOR_ID: connectorId,
  LLM_API_KEY: z.string().regex(/^[\x20-\x7e]*$/).refine(v=>v===v.trim()).default(''),
  LLM_MODE: z.enum(['disabled','test']).default('disabled'),
  LLM_TEST_DISCLOSURE: optionalSetting(z.string().max(8192)),
  LLM_TIMEOUT_MS: z.coerce.number().int().min(100).max(120000).default(60000),
  LLM_MAX_RESPONSE_MB: z.coerce.number().positive().max(2).optional(),
  UPSTREAM_TIMEOUT_MS: z.coerce.number().int().min(100).max(120000).default(20000),
  MAX_CONCURRENT_ANALYSES: z.coerce.number().int().min(1).max(50).default(4),
  SHUTDOWN_TIMEOUT_MS: z.coerce.number().int().min(1).max(2147483647).default(90000),
  DATA_POLICY_FILE: z.string().min(1).optional(),
}).merge(loggingConfigSchema).superRefine((config, ctx) => {
  if (config.LLM_MODE==='test') {
    for (const key of ['LLM_URL','LLM_ALLOWED_URL','LLM_API_KEY'] as const)
      if (!config[key]) ctx.addIssue({code:'custom',path:[key],message:'Required in TEST mode'});
  }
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
export class ConfigurationError extends Error {
  constructor(readonly parameters:string[]) {
    super('Invalid configuration: '+parameters.join(', '));
  }
}

// Runtime configuration is flat. Cache only immutable, schema-validated settings.
// Library callers can still supply independent Config objects and must be checked.
const validatedSplunk=new WeakMap<Config,z.infer<typeof splunkSettings>>();
export function requireSplunk(config:Config) {
  const known=validatedSplunk.get(config);
  if (known) return known;
  const result=splunkSettings.safeParse(config);
  if (!result.success || result.data.SPLUNK_INDEX_APIC===result.data.SPLUNK_INDEX_ACE)
    throw new ServiceError('SPLUNK_CONFIG','Missing or invalid Splunk configuration',500);
  return result.data;
}

export function connectorUrl(c:Partial<Config>) {
  if (!c.LLM_URL) throw new ConfigurationError(['LLM_URL']);
  return c.LLM_URL.replace(/\{(org|catalog|connector_id)\}/g,(_,key:keyof typeof connectorFields)=>{
    const field=connectorFields[key];
    const value=c[field];
    if (!value || !connectorId.safeParse(value).success) throw new ConfigurationError([field]);
    return encodeURIComponent(value);
  });
}

// Private transport checks also apply to programmatically constructed settings.
export function privateEndpoint(c:Partial<Config>) {
  const text=connectorUrl(c);
  if (!c.LLM_API_KEY || !/^[\x20-\x7e]+$/.test(c.LLM_API_KEY) || c.LLM_API_KEY.trim()!==c.LLM_API_KEY)
    throw new ConfigurationError(['LLM_API_KEY']);
  try {
    const url=new URL(text);
    const decoded=decodeURIComponent(text);
    const secrets=configuredSecrets(c);
    const key=c.LLM_API_KEY.replace(/^[^ ]+ +/,'');
    if (key) secrets.push(key);
    if (!/^https:\/\/[^/?#@\\\s{}]+(?:\/[^?#{}\\\s]*)?$/.test(text) || url.username || url.password ||
        /[\x00-\x1f\\?#]/.test(decoded) || /%(?:25|2f|5c)/i.test(text) ||
        secrets.some(s=>text.includes(s) || decoded.includes(s) || text.includes(Buffer.from(s).toString('base64url'))))
      throw new Error();
    if (c.LLM_MODE==='test' && (text!==url.href || c.LLM_ALLOWED_URL!==text))
      throw new ConfigurationError(['LLM_URL','LLM_ALLOWED_URL']);
    return url.href;
  } catch (error) {
    if (error instanceof ConfigurationError) throw error;
    throw new ConfigurationError(['LLM_URL']);
  }
}

export const tlsDisabled=()=>process.env.NODE_TLS_REJECT_UNAUTHORIZED==='0';

// Only explicitly selected local/debug configurations may opt out. A copy
// with edited fields cannot inherit this permission.
const debugSplunk=new WeakSet<Config>();

export class SplunkCaError extends ConfigurationError {
  constructor(readonly reason:'CA_UNAVAILABLE'|'CA_INVALID',readonly diagnosticCode?:string) {
    super(['SPLUNK_CA_FILE']);
  }
}

function readSplunkCa(file:string) {
  let pem:string;
  try {
    const info=statSync(file);
    if (!info.isFile() || info.size>1048576) throw new SplunkCaError('CA_INVALID');
    pem=readFileSync(file,'utf8');
  } catch (error) {
    if (error instanceof SplunkCaError) throw error;
    const code=(error as NodeJS.ErrnoException).code;
    throw new SplunkCaError('CA_UNAVAILABLE',code && ['ENOENT','EACCES','EPERM','ENOTDIR','ELOOP'].includes(code)?code:undefined);
  }
  // Reject partial bundles and unrelated PEM material before handing data to TLS.
  try {
    const blocks=pem.trim().split('-----END CERTIFICATE-----');
    if (blocks.length<2 || blocks.pop()!=='') throw new Error();
    for (const block of blocks) {
      const match=/^-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+)$/.exec(block.trim());
      if (!match) throw new Error();
      const der=match[1]!.replace(/[\r\n]/g,'');
      const cert=new X509Certificate(Buffer.from(der,'base64'));
      if (!cert.ca || cert.raw.toString('base64')!==der) throw new Error();
    }
    return pem;
  } catch { throw new SplunkCaError('CA_INVALID'); }
}

export function splunkTlsOptions(c:Config) {
  if (tlsDisabled()) throw new ConfigurationError(['NODE_TLS_REJECT_UNAUTHORIZED']);
  if (c.SPLUNK_TLS_VERIFY!==true && !debugSplunk.has(c))
    throw new ConfigurationError(['SPLUNK_TLS_VERIFY','APP_ENV']);
  if ((!c.SPLUNK_TLS_VERIFY || c.SPLUNK_CA_FILE) && !c.SPLUNK_HOSTNAME?.startsWith('https://'))
    throw new ConfigurationError(['SPLUNK_HOSTNAME']);
  return {rejectUnauthorized:c.SPLUNK_TLS_VERIFY,ca:c.SPLUNK_CA_FILE?readSplunkCa(c.SPLUNK_CA_FILE):undefined};
}

export function readConfig(env: NodeJS.ProcessEnv = process.env): Config {
  for (const key of ['PORT','LOG_HTTP_BODY_MAX_BYTES'] as const) {
    if (env[key]!==undefined && !env[key].trim()) throw new ConfigurationError([key]);
  }
  const mib = env.LLM_MAX_RESPONSE_MB;
  const bytes = mib === undefined ? undefined : Number(mib) * 1048576;
  if (bytes !== undefined && (!Number.isSafeInteger(bytes) ||
      (env.LLM_MAX_RESPONSE_BYTES !== undefined && Number(env.LLM_MAX_RESPONSE_BYTES) !== bytes)))
    throw new ConfigurationError(['LLM_MAX_RESPONSE_MB','LLM_MAX_RESPONSE_BYTES']);
  const result = configSchema.safeParse(bytes === undefined ? env : {...env, LLM_MAX_RESPONSE_BYTES:bytes});
  if (!result.success) throw new ConfigurationError([...new Set(result.error.issues.map(i=>String(i.path[0])))]);
  const c=Object.freeze(result.data);
  if (!c.SPLUNK_TLS_VERIFY) {
    if (env.APP_ENV!=='local' && env.APP_ENV!=='debug') throw new ConfigurationError(['SPLUNK_TLS_VERIFY','APP_ENV']);
    if (c.SPLUNK_CA_FILE) throw new ConfigurationError(['SPLUNK_TLS_VERIFY','SPLUNK_CA_FILE']);
    if (!c.SPLUNK_HOSTNAME?.startsWith('https://')) throw new ConfigurationError(['SPLUNK_TLS_VERIFY','SPLUNK_HOSTNAME']);
    debugSplunk.add(c);
  }
  if (c.LLM_MODE==='test') privateEndpoint(c);
  return c;
}

export function validateRuntime(c:Config) {
  splunkTlsOptions(c);
  if (c.APP_ENV==='prod' && c.LLM_MODE==='test') throw new ConfigurationError(['APP_ENV','LLM_MODE']);
  if (c.LLM_MODE==='test' && c.LOG_HTTP_BODY!=='none') throw new ConfigurationError(['LOG_HTTP_BODY']);
  const keys=['SPLUNK_HOSTNAME','SPLUNK_TOKEN','SPLUNK_INDEX_APIC','SPLUNK_INDEX_ACE'] as const;
  const missing=keys.filter(k=>!c[k]);
  // Local lifecycle diagnostics can run without upstream access, but cannot become ready.
  if (missing.length===keys.length && !c.SPLUNK_CA_FILE && c.APP_ENV==='local' && c.LLM_MODE==='disabled') return false;
  if (missing.length) throw new ConfigurationError(missing);
  if (c.SPLUNK_INDEX_APIC===c.SPLUNK_INDEX_ACE) throw new ConfigurationError(['SPLUNK_INDEX_APIC','SPLUNK_INDEX_ACE']);
  if (Object.isFrozen(c)) validatedSplunk.set(c,Object.freeze(requireSplunk(c)));
  return true;
}
