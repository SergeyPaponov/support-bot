import fs from 'node:fs';
import { createHash } from 'node:crypto';
import { z } from 'zod';
import type { Config } from '../config.js';
import { parseStructured } from '../sanitization/structured-json.js';
import { validatePolicy, type Policy } from '../sanitization/policy.js';
import { permissions } from './context-builder.js';

const digest = (value:string) => createHash('sha256').update(value).digest('hex');
const sha = z.string().regex(/^[a-f0-9]{64}$/);
const identity = z.strictObject({
  environment:z.literal('TEST'), deployment:z.string().regex(/^[a-z0-9-]{1,63}$/),
  revision:z.string().regex(/^[a-f0-9]{40}$/),
});
const release = identity.extend({
  endpoint:z.string().regex(/^https:\/\/aiplatform\.connector\.local\/api\/connectors\/[A-Za-z0-9_-]{1,200}$/),
  expiresAt:z.string().datetime(), policySha256:sha, transactionSha256:sha,
  field:z.enum(['transaction_id','global_transaction_id']),
  splunk:z.string(), apicIndex:z.string(), aceIndex:z.string(),
  platform:z.string(), org:z.string(), catalog:z.string(),
  disclosure:permissions, rules:z.array(z.unknown()).max(128).default([]),
});

// Dedicated, operator-mounted read-only volumes. Verify the actual open file,
// including projected Kubernetes symlinks, before interpreting any content.
function mounted(directory:string,name:string) {
  const fd=fs.openSync(directory+name,fs.constants.O_RDONLY | fs.constants.O_NONBLOCK);
  try {
    const st=fs.fstatSync(fd);
    if (!st.isFile() || st.uid!==0 || (st.mode & 0o222)!==0 || st.size<1 || st.size>128000 ||
        !fs.readlinkSync('/proc/self/fd/'+fd).startsWith(directory)) throw new Error();
    const bytes=Buffer.alloc(st.size+1);
    if (fs.readSync(fd,bytes,0,bytes.length,0)!==st.size) throw new Error();
    return new TextDecoder('utf-8',{fatal:true}).decode(bytes.subarray(0,st.size));
  } finally { fs.closeSync(fd); }
}

export function readTestRelease(c:Partial<Config>,id:string,policy:Policy) {
  const dir='/run/support-bot-test/';
  if (c.LLM_MODE!=='test' || c.LOG_HTTP_BODY!=='none' || c.LLM_TEST_RELEASE_FILE!==dir+'release.json' ||
      c.DATA_POLICY_FILE!==dir+'policy.json' || process.env.NODE_TLS_REJECT_UNAUTHORIZED==='0') throw new Error();
  const runtime=identity.parse(parseStructured(mounted('/run/support-bot-identity/','identity.json')));
  const raw=mounted(dir,'release.json');
  const grant=release.parse(parseStructured(raw));
  const data=mounted(dir,'policy.json');
  if (runtime.deployment!==grant.deployment || runtime.revision!==grant.revision ||
      grant.endpoint!==c.LLM_URL || Date.parse(grant.expiresAt)<=Date.now() ||
      grant.field!==c.APIC_TRANSACTION_FIELD || grant.transactionSha256!==digest(id) ||
      grant.splunk!==c.SPLUNK_HOSTNAME || grant.apicIndex!==c.SPLUNK_INDEX_APIC || grant.aceIndex!==c.SPLUNK_INDEX_ACE ||
      grant.platform!==c.APIC_PLATFORM_URL || grant.org!==c.APIC_ORG || grant.catalog!==c.APIC_CATALOG ||
      grant.policySha256!==digest(data) ||
      JSON.stringify(validatePolicy(parseStructured(data)))!==JSON.stringify(policy)) throw new Error();
  return {grant,fingerprint:digest(raw)};
}
