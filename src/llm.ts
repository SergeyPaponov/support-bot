import { z } from 'zod';
import type { Config } from './config.js';
import { ServiceError } from './contracts.js';
import { parseJson, requestText, type Fetch } from './http.js';
import { getLogger } from './observability/context.js';
import { traceFunction } from './observability/tracing.js';

export const LLM_SIZE_INSTRUCTION = 'The complete generated response must not exceed 2,097,152 bytes (2 MiB) when encoded as UTF-8. Keep the response concise, avoid unnecessary repetition, and prioritize relevant information. If necessary, reduce the level of detail while preserving the required response structure and valid output format.';
const envelopeSchema = z.object({ choices: z.array(z.object({ message: z.object({ content: z.string() }) })).min(1) });
export const requestCompletion = traceFunction('llm', 'requestCompletion', async function(config: Config, fetcher: Fetch, systemPrompt: string, context: string) {
  let content = '';
  await requestText(fetcher, 'LLM connector', config.LLM_URL, {
    method: 'POST', headers: { authorization: `Bearer ${config.LLM_API_KEY}`, 'content-type': 'application/json' },
    body: JSON.stringify({ model: config.LLM_MODEL, temperature: 0, max_tokens: 2500,
      response_format: { type: 'json_object' }, messages: [{ role: 'system', content: systemPrompt + '\n' + LLM_SIZE_INSTRUCTION }, { role: 'user', content: context }] }),
  }, config.UPSTREAM_TIMEOUT_MS, {
    // JSON escaping can use six wire bytes for one generated UTF-8 byte. Other
    // upstream integrations retain their original 1 MiB response limit.
    maxResponseBytes: 6 * config.LLM_MAX_RESPONSE_BYTES + 65536,
    oversizedCode: 'LLM_RESPONSE_TOO_LARGE',
    validateBody(text) {
      const envelope = envelopeSchema.safeParse(parseJson(text, 'LLM connector'));
      if (!envelope.success) throw new ServiceError('INVALID_LLM_RESPONSE', 'LLM connector returned an invalid completion');
      content = envelope.data.choices[0]!.message.content;
      const bytes = Buffer.byteLength(content, 'utf8');
      if (bytes > config.LLM_MAX_RESPONSE_BYTES) {
        getLogger()?.emit('warn', 'LLM_RESPONSE_LIMIT', { errorCode: 'LLM_RESPONSE_TOO_LARGE', generatedBytes: bytes, limitBytes: config.LLM_MAX_RESPONSE_BYTES });
        throw new ServiceError('LLM_RESPONSE_TOO_LARGE', 'LLM generated response exceeds the configured byte limit');
      }
    },
  });
  return content;
});
