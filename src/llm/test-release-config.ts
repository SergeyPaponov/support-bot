import type { Config } from '../config.js';
import { getLogger } from '../observability/context.js';
import { ServiceError } from '../contracts.js';
import { loadPolicy, type Policy } from '../sanitization/policy.js';
import { parseStructured } from '../sanitization/structured-json.js';
import { permissions } from './context-builder.js';

const connector = /^https:\/\/aiplatform\.connector\.local\/api\/connectors\/[A-Za-z0-9_-]{1,200}$/;

// Operators must independently restrict TEST credentials and connector egress.
// Request data cannot select the environment, destination or disclosure policy.
export function readTestRelease(c:Partial<Config>,policy:Policy) {
  function block(reason:string):never {
    getLogger()?.emit('warn','LLM_REQUEST_BLOCKED',{module:'llm',errorCode:reason});
    throw new ServiceError('LLM_RELEASE_PENDING','TEST connector unavailable',503);
  }
  if (c.LLM_MODE!=='test') block('LLM_DISABLED');
  if (c.LOG_HTTP_BODY!=='none') block('LLM_BODY_LOGGING_ENABLED');
  if (process.env.NODE_TLS_REJECT_UNAUTHORIZED==='0') block('LLM_TLS_VERIFICATION_DISABLED');
  if (!c.LLM_URL || !connector.test(c.LLM_URL)) block('LLM_INVALID_ENDPOINT');
  if (!c.LLM_API_KEY?.trim()) block('LLM_MISSING_CREDENTIAL');
  // Reject policy changes between preparing and consuming a capability.
  try {
    if (JSON.stringify(loadPolicy(c.DATA_POLICY_FILE))!==JSON.stringify(policy)) throw new Error();
  } catch { block('LLM_POLICY_UNAVAILABLE_OR_CHANGED'); }
  let disclosure;
  try {
    disclosure=permissions.parse(c.LLM_TEST_DISCLOSURE
      ? parseStructured(c.LLM_TEST_DISCLOSURE,false,8,512) : {});
  } catch { block('LLM_INVALID_DISCLOSURE'); }
  return {endpoint:c.LLM_URL,field:c.APIC_TRANSACTION_FIELD,disclosure};
}
