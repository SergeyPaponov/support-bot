import { z } from 'zod';
import { redactText } from '../redact.js';
import type { Registry } from '../sanitization/protected-values.js';

const prose=(max:number)=>z.string().trim().min(1).max(max);
const diagnosis=z.strictObject({
  summary:prose(2000), probableCause:prose(4000), confidence:z.enum(['low','medium','high']),
  evidence:z.array(z.strictObject({ref:z.string().regex(/^(?:splunk|proof):[1-9]\d{0,3}$/),explanation:prose(2000)})).max(50),
  nextSteps:z.array(prose(1000)).max(20),missingInformation:z.array(prose(1000)).max(20),
});

function unsafe(text:string) {
  return redactText(text,[])!==text ||
    /[{}<>\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060-\u206f]|(?:proof|splunk)\s*:|https?:|\b(?:curl|wget|bearer|basic|password|authorization|cookie|executed|ran|sent|performed)\b|выполнил|отправил|запустил/i.test(text) ||
    /\b(?:account(?:id|number)?|customerid|iban|pan|cvv|pin|privatekey|token|api[_-]?key)\s*[:=]|\b(?:I|we)\s+(?:have\s+)?(?:called|tested|posted|retried|submitted|made)\b/i.test(text) ||
    /(?:\d[ -]?){12}|\beyJ[\w-]+\.|-----BEGIN|[A-Za-z0-9+/_=-]{64}/.test(text);
}

// Free text is never trusted as a reference. Only IDs from this request may be cited.
export function protectAnalysis(input:unknown,refs:ReadonlySet<string>,guard:Registry) {
  const result=diagnosis.parse(input);
  const cited=new Set<string>();
  for (const {ref} of result.evidence) {
    if (!refs.has(ref) || cited.has(ref)) throw new Error();
    cited.add(ref);
  }
  if (refs.size && !cited.size) throw new Error();
  const fields=[result.summary,result.probableCause,...result.evidence.map(e=>e.explanation),
    ...result.nextSteps,...result.missingInformation].map(s=>s.normalize('NFKC'));
  const output=JSON.stringify(result);
  if (fields.some(unsafe) || guard.containsProtected(output,true) ||
      guard.containsProtected(fields.join('\n')) || guard.containsProtected(fields.join(''))) throw new Error();
  return output;
}
