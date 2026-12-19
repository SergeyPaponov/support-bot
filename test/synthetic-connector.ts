// Only loaded by isolated connector contract suites. Not part of the runtime image.
import { mock } from 'node:test';
import assert from 'node:assert/strict';
import { LlmRelease } from '../src/llm/release.js';
import type { Fetch } from '../src/http.js';

mock.method(LlmRelease,'requireApproval',(fetcher:Fetch,url:string)=>{
  assert.notEqual(fetcher,globalThis.fetch);
  assert.ok(['llm.example','127.0.0.1','example.invalid','requesttoapihost'].includes(new URL(url).hostname));
});
