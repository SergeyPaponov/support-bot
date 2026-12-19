import { z } from 'zod';

export const categories = ['REQUEST_VALIDATION','REQUEST_FORMAT','AUTHENTICATION','AUTHORIZATION',
  'RATE_LIMIT','ROUTING','BUSINESS_REJECTION','TRANSFORMATION_OR_MAPPING','CONNECTIVITY','TIMEOUT',
  'PROVIDER_ERROR','INTERNAL_TECHNICAL_ERROR','UNKNOWN'] as const;
export type Category = typeof categories[number];
const confidence = z.enum(['HIGH','MEDIUM','LOW']);
const origin = z.enum(['CLIENT','APIC','ACE','BACKEND','ACE_OR_BACKEND','UNKNOWN']);
const eventId = z.string().regex(/^splunk:[1-9]\d{0,3}$/);
const limitation = z.enum(['LOCAL_DETAILS_INCOMPLETE','NO_CONFIRMED_EVENTS','NO_APIC','NO_ACE','UNKNOWN_SOURCE','UNKNOWN_STEP',
  'UNVERIFIED_EVENTS','CORRELATION_CONFLICT','UNCERTAIN_GROUPING','MISSING_PROVIDER_RESPONSE',
  'MISSING_ACE_RESPONSE','MISSING_PROVIDER_REQUEST','MISSING_ACE_REQUEST','MISSING_DETAILS',
  'MISSING_TIMESTAMPS','SEARCH_INCOMPLETE','UPSTREAM_UNVERIFIED','CONFLICTING_STATUS','CANDIDATE_ONLY',
  'DETAILS_WITHHELD','NO_APPROVED_DIAGNOSIS','POSSIBLE_PROPAGATION','MULTIPLE_CLASSIFICATIONS','CONFLICTING_CONTRACT_RELEVANCE']);
export type Limitation = z.infer<typeof limitation>;
const reason = z.enum(['HTTP_ERROR','HTTP_SUCCESS','ACE_ERROR_LEVEL','ERROR_MESSAGE_PRESENT',
  'CANDIDATE_INDICATOR','REGEX_STATUS','PROVIDER_RETURN_CODE','POSSIBLE_PROPAGATION','CONFLICTING_STATUS','APPROVED_CODE','APPROVED_TEMPLATE']);
export type Reason = z.infer<typeof reason>;
const observation = z.strictObject({
  eventId, groupRef:z.string().regex(/^ace:[1-9]\d{0,3}$/).optional(),
  eventType:z.enum(['APIC_TRANSACTION','ACE_HTTP_REQUEST','ACE_REQUEST','PROVIDER_REQUEST',
    'PROVIDER_RESPONSE','ACE_RESPONSE','UNKNOWN']),
  location:z.enum(['APIC','ACE','PROVIDER_RESPONSE','UNKNOWN']),
  statusCertainty:z.enum(['CONFIRMED','AMBIGUOUS','CANDIDATE','UNKNOWN']),
  httpStatus:z.number().int().min(100).max(599).optional(),
  durationMs:z.number().min(0).max(86400000).optional(),
  reasonCodes:z.array(reason).max(reason.options.length),
});
const diagnosis = z.strictObject({
  eventId, category:z.enum(categories), categoryConfidence:confidence,
  observedLocation:observation.shape.location, observedLocationConfidence:confidence,
  suspectedOrigin:origin, alternatives:z.array(origin).max(3), rootCauseConfidence:confidence,
  contractRelevant:z.boolean().nullable(), factIndex:z.number().int().nonnegative().max(19999).optional(),
  reasonCode:reason, strongest:z.boolean(),
});
export type Diagnosis = z.infer<typeof diagnosis>;
export const classificationSchema = z.strictObject({
  outcome:z.enum(['FAILURE_OBSERVED','NO_ERROR_OBSERVED','INSUFFICIENT_EVIDENCE']),
  metadataOnly:z.boolean(), apiIdentity:z.enum(['AMBIGUOUS','MISSING','OBSERVED','PARTIAL']),
  observations:z.array(observation).max(1000),
  diagnoses:z.array(diagnosis).max(1000 * categories.length),
  limitations:z.array(limitation).max(limitation.options.length),
});
export type Classification = z.infer<typeof classificationSchema>;
export const planSchema = z.strictObject({
  strategy:z.enum(['CONTRACT_ANALYSIS','SECURITY_ANALYSIS','BUSINESS_ERROR_ANALYSIS','INTEGRATION_ANALYSIS',
    'INFRASTRUCTURE_ANALYSIS','GENERAL_ERROR_ANALYSIS','INSUFFICIENT_EVIDENCE']),
  swagger:z.enum(['REQUIRED','OPTIONAL','NOT_REQUIRED']),
  apiIdentity:classificationSchema.shape.apiIdentity,
  reasonCodes:z.array(z.enum(['DIRECT_CONTRACT_FAILURE','POSSIBLE_CONTRACT_RELEVANCE',
    'NO_CONTRACT_SIGNAL','CONTRACT_RELEVANCE_UNKNOWN','NON_CONTRACT_FAILURE','MULTIPLE_STRATEGIES','NO_CONFIRMED_FAILURE','API_IDENTITY_UNRESOLVED'])).min(1).max(6),
});
export type AnalysisPlan = z.infer<typeof planSchema>;
export const resultSchema = classificationSchema.extend({analysisPlan:planSchema});
export type AnalysisResult = z.infer<typeof resultSchema>;
