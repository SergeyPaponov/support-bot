import { privateEndpoint, tlsDisabled, type Config } from '../config.js';
import { getLogger } from '../observability/context.js';
import { ServiceError } from '../contracts.js';
import { loadPolicy, type Policy } from '../sanitization/policy.js';
import { parseStructured } from '../sanitization/structured-json.js';
import { permissions } from './context-builder.js';

export function parseDisclosure(text?:string) {
  return permissions.parse(text ? parseStructured(text,false,8,512) : {});
}

// Operators must independently restrict TEST credentials and connector egress.
// Request data cannot select the environment, destination or disclosure policy.
export function readTestRelease(c:Partial<Config>,policy:Policy) {
  function block(reason:string):never {
    getLogger()?.emit('warn','LLM_REQUEST_BLOCKED',{module:'llm',errorCode:reason});
    throw new ServiceError('LLM_RELEASE_PENDING','TEST connector unavailable',503);
  }
  if (c.LLM_MODE!=='test') block('LLM_DISABLED');
  if (c.LOG_HTTP_BODY!=='none') block('LLM_BODY_LOGGING_ENABLED');
  if (tlsDisabled()) block('LLM_TLS_VERIFICATION_DISABLED');

  if (!c.LLM_API_KEY?.trim()) block('LLM_MISSING_CREDENTIAL');
  let endpoint:string;
  try { endpoint=privateEndpoint(c); } catch { return block('LLM_INVALID_ENDPOINT'); }
  // Reject policy changes between preparing and consuming a capability.
  try {
    if (JSON.stringify(loadPolicy(c.DATA_POLICY_FILE))!==JSON.stringify(policy)) throw new Error();
  } catch { block('LLM_POLICY_UNAVAILABLE_OR_CHANGED'); }
  let disclosure;
  try {
    disclosure=parseDisclosure(c.LLM_TEST_DISCLOSURE);
  } catch { block('LLM_INVALID_DISCLOSURE'); }
  return {endpoint,field:c.APIC_TRANSACTION_FIELD,disclosure};
}
