import type { Config } from '../config.js';
import { loadPolicy, type Policy } from '../sanitization/policy.js';
import { parseStructured } from '../sanitization/structured-json.js';
import { permissions } from './context-builder.js';

const connector = /^https:\/\/aiplatform\.connector\.local\/api\/connectors\/[A-Za-z0-9_-]{1,200}$/;

// Operators must independently restrict TEST credentials and connector egress.
// Request data cannot select the environment, destination or disclosure policy.
export function readTestRelease(c:Partial<Config>,policy:Policy) {
  if (c.NODE_ENV!=='test' || (process.env.NODE_ENV && process.env.NODE_ENV!=='test') ||
      c.LLM_MODE!=='test' || c.LOG_HTTP_BODY!=='none' || process.env.NODE_TLS_REJECT_UNAUTHORIZED==='0' ||
      !c.LLM_URL || !connector.test(c.LLM_URL) || !c.LLM_API_KEY?.trim() ||
      !c.SPLUNK_INDEX_APIC || !c.SPLUNK_INDEX_ACE || !c.APIC_TRANSACTION_FIELD ||
      JSON.stringify(loadPolicy(c.DATA_POLICY_FILE))!==JSON.stringify(policy)) throw new Error();

  const disclosure=permissions.parse(c.LLM_TEST_DISCLOSURE
    ? parseStructured(c.LLM_TEST_DISCLOSURE,false,8,512) : {});
  return {endpoint:c.LLM_URL,field:c.APIC_TRANSACTION_FIELD,apicIndex:c.SPLUNK_INDEX_APIC,
    aceIndex:c.SPLUNK_INDEX_ACE,disclosure};
}
