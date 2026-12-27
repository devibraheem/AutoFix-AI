import type { Finding } from '../types/api'

export type FindingGroupKey = 'confirmed' | 'heuristic' | 'uncertain' | 'dismissed'

export const GROUP_META: Record<FindingGroupKey, { title: string; note: string }> = {
  confirmed: {
    title: 'Confirmed or measured defects',
    note: 'Reproduced, measured, or confirmed by AIBV validation.',
  },
  heuristic: {
    title: 'Heuristic recommendations and potential weaknesses',
    note: 'Not confirmed defects. These are suggestions, potential weaknesses or optimization opportunities that need human judgement.',
  },
  uncertain: {
    title: 'Unvalidated or uncertain',
    note: 'Not yet validated, or validation was inconclusive. Do not treat these as confirmed.',
  },
  dismissed: {
    title: 'Dismissed by validation',
    note: 'AIBV decided these were agent errors, environment failures or expected behavior.',
  },
}

export const GROUP_ORDER: FindingGroupKey[] = ['confirmed', 'heuristic', 'uncertain', 'dismissed']

const HEURISTIC = new Set(['heuristic_recommendation', 'potential_weakness', 'optimization_opportunity'])
const CONFIRMED = new Set(['measurable_defect', 'confirmed_issue', 'measured_defect'])
const DISMISSED = new Set(['agent_error', 'environment_failure', 'expected_behavior'])

/**
 * Heuristic classifications are checked FIRST and can never land in the confirmed group,
 * regardless of validation status.
 */
export function groupOf(f: Pick<Finding, 'classification' | 'validation_status'>): FindingGroupKey {
  const c = f.classification
  if (c && HEURISTIC.has(c)) return 'heuristic'
  if (DISMISSED.has(f.validation_status)) return 'dismissed'
  if (c === 'uncertain') return 'uncertain'
  if (c && CONFIRMED.has(c)) return 'confirmed'
  if (f.validation_status === 'confirmed_bug') return 'confirmed'
  return 'uncertain'
}

export function groupFindings(findings: Finding[]): Record<FindingGroupKey, Finding[]> {
  const out: Record<FindingGroupKey, Finding[]> = { confirmed: [], heuristic: [], uncertain: [], dismissed: [] }
  for (const f of findings) out[groupOf(f)].push(f)
  return out
}

export const CLASSIFICATION_LABEL: Record<string, string> = {
  measurable_defect: 'Measurable defect',
  heuristic_recommendation: 'Heuristic recommendation',
  uncertain: 'Uncertain',
  confirmed_issue: 'Confirmed issue',
  potential_weakness: 'Potential weakness',
  measured_defect: 'Measured defect',
  optimization_opportunity: 'Optimization opportunity',
}
