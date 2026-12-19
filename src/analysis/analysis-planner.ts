import { classificationSchema, planSchema, type AnalysisPlan, type Classification, type Category } from './contracts.js';

const strategies: Record<Category, AnalysisPlan['strategy']> = {
  REQUEST_VALIDATION:'CONTRACT_ANALYSIS', REQUEST_FORMAT:'CONTRACT_ANALYSIS',
  AUTHENTICATION:'SECURITY_ANALYSIS', AUTHORIZATION:'SECURITY_ANALYSIS', RATE_LIMIT:'SECURITY_ANALYSIS',
  ROUTING:'INTEGRATION_ANALYSIS', BUSINESS_REJECTION:'BUSINESS_ERROR_ANALYSIS',
  TRANSFORMATION_OR_MAPPING:'INTEGRATION_ANALYSIS', PROVIDER_ERROR:'INTEGRATION_ANALYSIS',
  CONNECTIVITY:'INFRASTRUCTURE_ANALYSIS', TIMEOUT:'INFRASTRUCTURE_ANALYSIS',
  INTERNAL_TECHNICAL_ERROR:'GENERAL_ERROR_ANALYSIS', UNKNOWN:'GENERAL_ERROR_ANALYSIS',
};

export function planAnalysis(input: Classification): AnalysisPlan {
  const { diagnoses, observations, apiIdentity } = classificationSchema.parse(input);
  // Unclassified echoes do not override a specific diagnosis elsewhere in the chain.
  const specific = diagnoses.filter(d => d.category !== 'UNKNOWN');
  const options = new Set(specific.map(d => strategies[d.category]));
  const strategy = options.size === 1 ? [...options][0]! :
    diagnoses.length ? 'GENERAL_ERROR_ANALYSIS' : 'INSUFFICIENT_EVIDENCE';
  const required = specific.some(d => d.contractRelevant && strategies[d.category] === 'CONTRACT_ANALYSIS' &&
    d.categoryConfidence === 'HIGH');
  const byId = new Map(observations.map(o => [o.eventId,o]));
  // An unexplained request-shape status can benefit from a specification. Avoid treating
  // a compatible gateway echo of a known non-contract failure as a second contract signal.
  const explained = new Set(specific.flatMap(d => {
    const o = byId.get(d.eventId);
    return d.contractRelevant === false && d.categoryConfidence === 'HIGH' && o?.groupRef &&
      o.reasonCodes.includes('POSSIBLE_PROPAGATION') ? [o.httpStatus] : [];
  }));
  const optional = diagnoses.some(d => {
    if (d.contractRelevant === true) return true;
    if (d.contractRelevant === false && d.categoryConfidence === 'HIGH') return false;
    const o = byId.get(d.eventId);
    if (!o || !['APIC','ACE'].includes(o.location) || ![400,405,406,415,422].includes(o.httpStatus ?? 0)) return false;
    return !(o.location === 'APIC' && o.reasonCodes.includes('POSSIBLE_PROPAGATION') && explained.has(o.httpStatus));
  });
  const swagger = required ? 'REQUIRED' : optional ? 'OPTIONAL' : 'NOT_REQUIRED';
  const uncertain = diagnoses.some(d=>d.contractRelevant === null || d.categoryConfidence === 'LOW');
  const reasonCodes: AnalysisPlan['reasonCodes'] = [];
  if (required) reasonCodes.push('DIRECT_CONTRACT_FAILURE');
  else if (optional) reasonCodes.push('POSSIBLE_CONTRACT_RELEVANCE');
  else if (!diagnoses.length) reasonCodes.push('NO_CONFIRMED_FAILURE');
  else reasonCodes.push(uncertain ? 'NO_CONTRACT_SIGNAL' : 'NON_CONTRACT_FAILURE');
  if (uncertain) reasonCodes.push('CONTRACT_RELEVANCE_UNKNOWN');
  if (options.size > 1) reasonCodes.push('MULTIPLE_STRATEGIES');
  if (swagger !== 'NOT_REQUIRED' && apiIdentity !== 'OBSERVED') reasonCodes.push('API_IDENTITY_UNRESOLVED');
  return planSchema.parse({strategy, swagger, apiIdentity, reasonCodes});
}
