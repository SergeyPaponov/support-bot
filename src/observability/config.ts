import { z } from 'zod';

const bool = z.preprocess(v => v === 'true' ? true : v === 'false' ? false : v, z.boolean());
export const loggingConfigSchema = z.object({
  LOG_FORMAT: z.enum(['json', 'pretty']).default('json'),
  LOG_LEVEL: z.enum(['trace', 'debug', 'info', 'warn', 'error', 'fatal']).default('debug'),
  LOG_DESTINATION: z.enum(['stdout', 'file', 'both']).default('both'),
  LOG_DIR: z.string().min(1).default('./logs'),
  LOG_FILE_NAME: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_-]*(?:\.log)?$/).max(100)
    .refine(v => !/^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(v), 'Unsafe file name').default('support-bot.log'),
  LOG_MAX_FILE_SIZE_BYTES: z.coerce.number().int().min(512).max(5242880).default(5242880),
  LOG_MAX_FILES: z.coerce.number().int().min(1).max(5).default(5),
  LOG_FUNCTION_TRACE: bool.default(true),
  LOG_HTTP_BODY: z.enum(['all', 'errors', 'none']).default('all'),
  LOG_HTTP_BODY_MAX_BYTES: z.coerce.number().int().min(0).max(1048576).default(65536),
  LOG_INCLUDE_STACK: bool.default(true),
  LOG_ADDITIONAL_SENSITIVE_FIELDS: z.string().max(4096).default(''),
  LLM_MAX_RESPONSE_BYTES: z.coerce.number().int().min(1).max(2097152).default(2097152),
});
export type LoggingConfig = z.infer<typeof loggingConfigSchema>;
export function readLoggingConfig(env: Record<string, unknown> = {}) {
  const parsed = loggingConfigSchema.safeParse(env);
  if (!parsed.success) throw new LoggingConfigError(parsed.error.issues.map(i=>String(i.path[0])));
  return parsed.data;
}

export class LoggingConfigError extends Error {
  constructor(readonly parameters:string[]) { super('Invalid logging configuration'); }
}
