import type { AgentCapability, Platform } from '../types/api'

export const AGENT_LABELS: Record<string, string> = {
  a1_functional: 'Functional Testing',
  a2_hci: 'HCI & UX',
  a3_security: 'Security Analysis',
  a4_performance: 'Performance Testing',
  a5_validation: 'AIBV Validation',
  a6_repair: 'Automatic Repair',
  a7_verification: 'Verification',
}

export const agentLabel = (id: string, fallback?: string) => AGENT_LABELS[id] ?? fallback ?? id

const byId = (agents: AgentCapability[]) => new Map(agents.map((a) => [a.id, a]))

/** All transitive requirements of an agent (excluding itself). */
export function transitiveRequires(agents: AgentCapability[], id: string): string[] {
  const map = byId(agents)
  const out: string[] = []
  const seen = new Set<string>([id])
  const walk = (x: string) => {
    for (const r of map.get(x)?.requires ?? []) {
      if (seen.has(r)) continue
      seen.add(r)
      out.push(r)
      walk(r)
    }
  }
  walk(id)
  return out
}

/** All agents that (transitively) depend on `id`. */
export function transitiveDependants(agents: AgentCapability[], id: string): string[] {
  return agents.filter((a) => a.id !== id && transitiveRequires(agents, a.id).includes(id)).map((a) => a.id)
}

/**
 * Why an agent cannot be selected, or null if it can. An agent is blocked when it, or anything it
 * requires, is not implemented / available / selectable, or does not support the platform.
 */
export function blockedReason(agents: AgentCapability[], id: string, platform?: Platform): string | null {
  const map = byId(agents)
  const self = map.get(id)
  if (!self) return 'Unknown agent'
  if (platform && !self.platforms.includes(platform)) return `Not available for ${platform} targets`
  for (const x of [id, ...transitiveRequires(agents, id)]) {
    const a = map.get(x)
    if (!a) return `Requires unknown agent ${x}`
    const prefix = x === id ? '' : `Requires ${agentLabel(a.id, a.name)}, which is unavailable: `
    if (!a.implemented) return `${prefix}${a.reason ?? 'Not implemented yet'}`
    if (!a.available) return `${prefix}${a.reason ?? 'Currently unavailable'}`
    if (!a.selectable) return `${prefix}${a.reason ?? 'Not selectable'}`
    if (platform && !a.platforms.includes(platform)) return `Requires ${agentLabel(a.id, a.name)}, which does not support ${platform}`
  }
  return null
}

export interface SelectionChange {
  selected: string[]
  /** requirements that were selected automatically */
  added: string[]
  /** dependants that were deselected automatically */
  removed: string[]
}

export function selectAgent(agents: AgentCapability[], selected: string[], id: string, platform?: Platform): SelectionChange {
  if (blockedReason(agents, id, platform) || selected.includes(id)) return { selected, added: [], removed: [] }
  const added = transitiveRequires(agents, id).filter((r) => !selected.includes(r))
  return { selected: [...selected, ...added, id], added, removed: [] }
}

export function deselectAgent(agents: AgentCapability[], selected: string[], id: string): SelectionChange {
  const dependants = transitiveDependants(agents, id).filter((d) => selected.includes(d))
  const drop = new Set([id, ...dependants])
  return { selected: selected.filter((s) => !drop.has(s)), added: [], removed: dependants }
}

/** Closes a selection over its requirements and drops blocked agents (defence in depth). */
export function normalizeSelection(agents: AgentCapability[], selected: string[], platform?: Platform): string[] {
  const out = new Set<string>()
  for (const id of selected) {
    if (blockedReason(agents, id, platform)) continue
    for (const r of transitiveRequires(agents, id)) out.add(r)
    out.add(id)
  }
  return [...out]
}
