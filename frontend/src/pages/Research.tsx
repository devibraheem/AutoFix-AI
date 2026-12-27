import { Async } from '../components/Async'
import { StatusBadge } from '../components/Badge'
import { Card } from '../components/Card'
import { EmptyState } from '../components/EmptyState'
import { api } from '../lib/api'
import { fmtDate } from '../lib/format'
import { useAsync } from '../lib/hooks'

const json = (v: unknown) => (v === null || v === undefined ? null : JSON.stringify(v, null, 2))

export function ResearchPage() {
  const state = useAsync(() => api.getExperiments(), [])
  return (
    <div className="stack">
      <h1 className="page-title">Research dashboard</h1>
      <div className="alert warn" data-testid="research-caveat">
        <strong>Read with care.</strong> Benchmarks shown here are authored by the same team that built Auto Detect & Fix. They are recorded experiment results, not a measure of general accuracy.
      </div>
      <Async state={state} lines={4}>
        {(list) =>
          list.length === 0 ? (
            <Card>
              <EmptyState title="No experiments recorded">No experiment results have been recorded yet.</EmptyState>
            </Card>
          ) : (
            <div className="stack" data-testid="experiments">
              {list.map((x) => (
                <Card key={x.id} title={x.name} testId={`experiment-${x.id}`} actions={<StatusBadge status={x.status} />}>
                  {x.hypothesis && (
                    <p>
                      <strong>Hypothesis:</strong> {x.hypothesis}
                    </p>
                  )}
                  <p className="muted small">
                    Completed: {fmtDate(x.completed_at)} · Source: {x.source ?? 'not stated'}
                  </p>
                  <div className="grid cols-2">
                    <details open>
                      <summary>Results</summary>
                      {json(x.results) ? <pre className="scroll" tabIndex={0}>{json(x.results)}</pre> : <p className="muted small">No results recorded.</p>}
                    </details>
                    <details>
                      <summary>Configuration</summary>
                      {json(x.config) ? <pre className="scroll" tabIndex={0}>{json(x.config)}</pre> : <p className="muted small">No configuration recorded.</p>}
                    </details>
                  </div>
                </Card>
              ))}
            </div>
          )
        }
      </Async>
    </div>
  )
}
