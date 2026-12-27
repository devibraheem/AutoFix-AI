import { agentLabel } from '../lib/agents'
import { groupOf, type FindingGroupKey } from '../lib/classification'
import { humanize } from '../lib/format'
import type { Finding } from '../types/api'
import { ClassificationBadge, ConfidenceBadge, SeverityBadge, StatusBadge } from './Badge'
import { EvidenceViewer } from './EvidenceViewer'

export function FindingCard({ finding: f, group }: { finding: Finding; group?: FindingGroupKey }) {
  const g = group ?? groupOf(f)
  const repro = f.reproduction
  const hasRepro = Boolean(repro && (repro.steps?.length || repro.expected || repro.actual || (repro.environment && Object.keys(repro.environment).length)))
  return (
    <article className={`finding ${g}`} data-testid={`finding-${f.id}`} data-group={g} aria-labelledby={`ft-${f.id}`}>
      <div className="row between" style={{ alignItems: 'flex-start' }}>
        <h4 id={`ft-${f.id}`} style={{ margin: 0 }}>
          {f.title}
        </h4>
        <div className="row">
          <SeverityBadge severity={f.severity} />
          <ConfidenceBadge confidence={f.confidence} />
        </div>
      </div>
      <div className="row" style={{ margin: '8px 0' }}>
        <ClassificationBadge classification={f.classification} />
        <StatusBadge status={f.validation_status} testId="validation-badge" />
        <span className="badge neutral">{humanize(f.category)}</span>
        <span className="muted small">found by {agentLabel(f.source_agent)}</span>
      </div>
      {f.affected_resource && (
        <p className="small">
          Affected: <span className="mono">{f.affected_resource}</span>
        </p>
      )}
      {f.description && <p>{f.description}</p>}

      {hasRepro && (
        <details>
          <summary>Reproduction details</summary>
          <div className="stack" style={{ marginTop: 8 }} data-testid={`repro-${f.id}`}>
            {repro?.steps && repro.steps.length > 0 && (
              <ol style={{ margin: 0, paddingLeft: 20 }}>
                {repro.steps.map((s, i) => (
                  <li key={i}>{s}</li>
                ))}
              </ol>
            )}
            <dl style={{ margin: 0 }} className="finding">
              {repro?.expected && (
                <>
                  <dt>Expected</dt>
                  <dd>{repro.expected}</dd>
                </>
              )}
              {repro?.actual && (
                <>
                  <dt>Actual</dt>
                  <dd>{repro.actual}</dd>
                </>
              )}
            </dl>
            {repro?.environment && Object.keys(repro.environment).length > 0 && (
              <pre className="scroll" tabIndex={0}>
                {JSON.stringify(repro.environment, null, 2)}
              </pre>
            )}
          </div>
        </details>
      )}

      <details>
        <summary>Evidence ({f.evidence?.length ?? 0})</summary>
        <div style={{ marginTop: 8 }}>
          <EvidenceViewer evidence={f.evidence ?? []} />
        </div>
      </details>

      {f.solution && (
        <div className="alert info" style={{ marginTop: 12 }} data-testid={`solution-${f.id}`}>
          <strong>Suggested solution</strong>
          <p style={{ margin: '4px 0 0' }}>{f.solution.text}</p>
          <p className="small" style={{ margin: '4px 0 0' }}>
            {f.solution.automatic_repair_possible ? 'An automatic repair proposal can be generated (requires your approval).' : 'No automatic repair available for this finding.'}
          </p>
        </div>
      )}
    </article>
  )
}
