import { ServiceError } from '../contracts.js';
import type { Fetch } from '../http.js';
import type { Config } from '../config.js';
import type { Policy } from '../sanitization/policy.js';
import { readTestRelease } from './test-release-config.js';

export class LlmRelease {
  // Legacy callers can never obtain TEST authorization.
  static requireApproval(_fetcher: Fetch, _url: string): void {
    throw new ServiceError('LLM_RELEASE_PENDING','LLM security approval pending',503);
  }

  static requireTest(config:Partial<Config>, id:string, policy:Policy, fingerprint?:string) {
    try {
      const permit=readTestRelease(config,id,policy);
      if (fingerprint!==undefined && fingerprint!==permit.fingerprint) throw new Error();
      return permit;
    } catch { throw new ServiceError('LLM_RELEASE_PENDING','LLM security approval pending',503); }
  }
}
