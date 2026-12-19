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
  const { diagnoses, apiIdentity } = classificationSchema.parse(input);
  // Unclassified echoes do not override a specific diagnosis elsewhere in the chain.
  const specific = diagnoses.filter(d => d.category !== 'UNKNOWN');
  const options = new Set(specific.map(d => strategies[d.category]));
  const strategy = options.size === 1 ? [...options][0]! :
    diagnoses.length ? 'GENERAL_ERROR_ANALYSIS' : 'INSUFFICIENT_EVIDENCE';
  const required = specific.some(d => strategies[d.category] === 'CONTRACT_ANALYSIS' && d.categoryConfidence === 'HIGH');
  const optional = specific.some(d => d.contractRelevant);
  const swagger = required ? 'REQUIRED' : optional ? 'OPTIONAL' : 'NOT_REQUIRED';
  const reasonCodes: AnalysisPlan['reasonCodes'] = [
    required ? 'DIRECT_CONTRACT_FAILURE' : optional ? 'POSSIBLE_CONTRACT_RELEVANCE' :
      diagnoses.length ? 'NO_CONTRACT_SIGNAL' : 'NO_CONFIRMED_FAILURE',
  ];
  if (options.size > 1) reasonCodes.push('MULTIPLE_STRATEGIES');
  if (swagger !== 'NOT_REQUIRED' && apiIdentity !== 'OBSERVED') reasonCodes.push('API_IDENTITY_UNRESOLVED');
  return planSchema.parse({strategy, swagger, apiIdentity, reasonCodes});
}
