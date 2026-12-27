import { CLASSIFICATION_LABEL } from '../lib/classification'
import { fmtPct, humanize } from '../lib/format'

export type Tone = 'neutral' | 'ok' | 'warn' | 'bad' | 'info'

export function Badge({ tone = 'neutral', children, testId, title }: { tone?: Tone; children: React.ReactNode; testId?: string; title?: string }) {
  return (
    <span className={`badge ${tone}`} data-testid={testId} title={title}>
      {children}
    </span>
  )
}

const SEVERITY_TONE: Record<string, Tone> = { info: 'info', low: 'neutral', medium: 'warn', high: 'bad', critical: 'bad' }

export const SeverityBadge = ({ severity }: { severity: string }) => (
  <Badge tone={SEVERITY_TONE[severity] ?? 'neutral'} testId="severity-badge">
    {severity}
  </Badge>
)

export const ConfidenceBadge = ({ confidence }: { confidence: number | null | undefined }) => (
  <Badge tone="neutral" testId="confidence-badge" title="Confidence reported by the agent">
    confidence {fmtPct(confidence)}
  </Badge>
)

const STATE_TONE: Record<string, Tone> = {
  queued: 'neutral',
  running: 'info',
  completed: 'ok',
  failed: 'bad',
  skipped: 'neutral',
  unavailable: 'warn',
  cancelled: 'warn',
  proposed: 'info',
  applied_to_branch: 'ok',
  rejected: 'neutral',
  verified: 'ok',
  confirmed_bug: 'bad',
  confirmed_defect: 'bad',
  unvalidated: 'neutral',
  inconclusive: 'warn',
  uncertain: 'warn',
  agent_error: 'neutral',
  agent_mistake: 'neutral',
  environment_failure: 'neutral',
  expected_behavior: 'neutral',
}

export const StatusBadge = ({ status, testId }: { status: string; testId?: string }) => (
  <Badge tone={STATE_TONE[status] ?? 'neutral'} testId={testId}>
    {humanize(status)}
  </Badge>
)

export function ClassificationBadge({ classification }: { classification: string | null }) {
  if (!classification) return null
  const heuristic = ['heuristic_recommendation', 'potential_weakness', 'optimization_opportunity'].includes(classification)
  return (
    <Badge tone={heuristic ? 'warn' : classification === 'uncertain' ? 'neutral' : 'bad'} testId="classification-badge">
      {CLASSIFICATION_LABEL[classification] ?? humanize(classification)}
      {heuristic ? ' (not a confirmed defect)' : ''}
    </Badge>
  )
}
