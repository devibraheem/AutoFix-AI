import { describe, expect, it } from 'vitest'
import { makeAgents } from '../test/fixtures'
import { blockedReason, deselectAgent, normalizeSelection, selectAgent, transitiveDependants, transitiveRequires } from './agents'

describe('agent dependency logic', () => {
  const agents = makeAgents()

  it('computes transitive requirements and dependants', () => {
    expect(transitiveRequires(agents, 'a7_verification').sort()).toEqual(['a1_functional', 'a5_validation', 'a6_repair'])
    expect(transitiveDependants(agents, 'a1_functional').sort()).toEqual(['a5_validation', 'a6_repair', 'a7_verification'])
  })

  it('auto-selects requirements when selecting an agent', () => {
    const r = selectAgent(agents, [], 'a6_repair')
    expect(r.selected.sort()).toEqual(['a1_functional', 'a5_validation', 'a6_repair'])
    expect(r.added.sort()).toEqual(['a1_functional', 'a5_validation'])
  })

  it('does not report already-selected requirements as added', () => {
    const r = selectAgent(agents, ['a1_functional'], 'a5_validation')
    expect(r.added).toEqual([])
    expect(r.selected).toContain('a5_validation')
  })

  it('deselecting a required agent deselects all dependants', () => {
    const r = deselectAgent(agents, ['a1_functional', 'a5_validation', 'a6_repair', 'a2_hci'], 'a1_functional')
    expect(r.selected).toEqual(['a2_hci'])
    expect(r.removed.sort()).toEqual(['a5_validation', 'a6_repair'])
  })

  it('unavailable agents cannot be selected and expose their reason', () => {
    const a = makeAgents({ a3_security: { available: false, reason: 'MobSF not configured' } })
    expect(blockedReason(a, 'a3_security')).toBe('MobSF not configured')
    expect(selectAgent(a, [], 'a3_security').selected).toEqual([])
  })

  it('not-implemented and non-selectable agents are blocked', () => {
    const a = makeAgents({ a2_hci: { implemented: false, available: false, reason: 'Not implemented yet' }, a4_performance: { selectable: false } })
    expect(blockedReason(a, 'a2_hci')).toBe('Not implemented yet')
    expect(blockedReason(a, 'a4_performance')).not.toBeNull()
  })

  it('an agent is blocked when one of its requirements is unavailable (no bypass)', () => {
    const a = makeAgents({ a1_functional: { available: false, reason: 'Browser worker down' } })
    expect(blockedReason(a, 'a5_validation')).toContain('Browser worker down')
    expect(selectAgent(a, [], 'a6_repair').selected).toEqual([])
  })

  it('platform filtering blocks agents that do not support it', () => {
    expect(blockedReason(agents, 'a1_functional', 'android')).toContain('android')
  })

  it('normalizeSelection closes over requirements and drops blocked agents', () => {
    const a = makeAgents({ a3_security: { available: false, reason: 'x' } })
    expect(normalizeSelection(a, ['a7_verification', 'a3_security']).sort()).toEqual(['a1_functional', 'a5_validation', 'a6_repair', 'a7_verification'])
  })
})
