import type { AgentProgress, Scan } from '../types/api'

export const POLL_MS = 1500
export const FINISHED = new Set(['completed', 'failed', 'skipped', 'unavailable'])

export function agentRows(scan: Scan): Array<{ id: string; progress?: AgentProgress }> {
  const progress = scan.progress?.agents ?? []
  const ids = [...(scan.enabled_agents ?? [])]
  for (const p of progress) if (!ids.includes(p.agent_id)) ids.push(p.agent_id)
  return ids.map((id) => ({ id, progress: progress.find((p) => p.agent_id === id) }))
}

