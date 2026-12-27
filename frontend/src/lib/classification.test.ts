import { describe, expect, it } from 'vitest'
import { makeFinding } from '../test/fixtures'
import { groupFindings, groupOf } from './classification'

describe('classification grouping', () => {
  it('heuristic classifications never land in the confirmed group, even if validated', () => {
    for (const c of ['heuristic_recommendation', 'potential_weakness', 'optimization_opportunity']) {
      expect(groupOf({ classification: c, validation_status: 'confirmed_bug' })).toBe('heuristic')
    }
  })

  it('confirmed classifications and confirmed_bug status are confirmed', () => {
    expect(groupOf({ classification: 'measurable_defect', validation_status: 'unvalidated' })).toBe('confirmed')
    expect(groupOf({ classification: 'confirmed_issue', validation_status: 'unvalidated' })).toBe('confirmed')
    expect(groupOf({ classification: 'measured_defect', validation_status: 'unvalidated' })).toBe('confirmed')
    expect(groupOf({ classification: null, validation_status: 'confirmed_bug' })).toBe('confirmed')
  })

  it('unvalidated or uncertain findings are not confirmed', () => {
    expect(groupOf({ classification: null, validation_status: 'unvalidated' })).toBe('uncertain')
    expect(groupOf({ classification: 'uncertain', validation_status: 'inconclusive' })).toBe('uncertain')
  })

  it('validation dismissals override a defect classification', () => {
    expect(groupOf({ classification: 'measurable_defect', validation_status: 'agent_error' })).toBe('dismissed')
  })

  it('groupFindings separates mixed input', () => {
    const g = groupFindings([
      makeFinding({ id: 'a', classification: 'confirmed_issue' }),
      makeFinding({ id: 'b', classification: 'potential_weakness' }),
      makeFinding({ id: 'c', classification: 'heuristic_recommendation' }),
    ])
    expect(g.confirmed.map((f) => f.id)).toEqual(['a'])
    expect(g.heuristic.map((f) => f.id)).toEqual(['b', 'c'])
  })
})
