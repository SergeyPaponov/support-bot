import { ServiceError } from '../contracts.js';
import type { Fetch } from '../http.js';

// Both connectors must pass this decision before entering the HTTP transport.
// There is deliberately no runtime grant, environment switch or injected-fetch exception.
export class LlmRelease {
  static requireApproval(_fetcher: Fetch, _url: string): void {
    throw new ServiceError('LLM_RELEASE_PENDING','LLM security approval pending',503);
  }
}
