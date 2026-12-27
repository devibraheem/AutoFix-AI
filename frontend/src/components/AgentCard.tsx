import { agentLabel } from '../lib/agents'
import { fmtDuration } from '../lib/format'
import type { AgentProgress, AgentState } from '../types/api'
import { StatusBadge } from './Badge'

const STATE_TEXT: Record<AgentState, string> = {
  queued: 'Waiting to start',
  running: 'Running',
  completed: 'Completed',
  failed: 'Failed',
  skipped: 'Skipped',
  unavailable: 'Unavailable',
}

/** Renders ONLY what the backend reported: null durations / counts are not shown. */
export function AgentCard({ agentId, name, progress }: { agentId: string; name?: string; progress?: AgentProgress }) {
  const state: AgentState = progress?.state ?? 'queued'
  const duration = fmtDuration(progress?.duration_seconds)
  const count = progress?.findings_count
  return (
    <article className="agent-card" data-testid={`agent-card-${agentId}`} data-state={state} aria-label={`${agentLabel(agentId, name)}: ${STATE_TEXT[state]}`}>
      <div className="row between">
        <h3 style={{ margin: 0 }}>{agentLabel(agentId, name)}</h3>
        <StatusBadge status={state} testId={`agent-state-${agentId}`} />
      </div>
      <p className="muted small" style={{ margin: '8px 0 0' }}>
        {STATE_TEXT[state]}
      </p>
      {duration !== null && (
        <p className="small" style={{ margin: '4px 0 0' }} data-testid={`agent-duration-${agentId}`}>
          Duration: {duration}
        </p>
      )}
      {typeof count === 'number' && (
        <p className="small" style={{ margin: '4px 0 0' }} data-testid={`agent-findings-${agentId}`}>
          Findings: {count}
        </p>
      )}
      {progress?.detail && (
        <p className="small muted" style={{ margin: '4px 0 0' }} data-testid={`agent-detail-${agentId}`}>
          {progress.detail}
        </p>
      )}
    </article>
  )
}
