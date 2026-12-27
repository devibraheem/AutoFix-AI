import { useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { Async } from '../components/Async'
import { Badge, StatusBadge } from '../components/Badge'
import { Card } from '../components/Card'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { DiffView } from '../components/DiffView'
import { EmptyState } from '../components/EmptyState'
import { FindingGroups } from '../components/FindingGroups'
import { api, errorMessage } from '../lib/api'
import { fmtDate, fmtNum, humanize } from '../lib/format'
import { useAsync } from '../lib/hooks'
import type { Finding, FindingCategory, FinalStatus, Repair, RepairComparison, RepairStage } from '../types/api'

const useScanId = () => useParams().id ?? ''

/* ---------- Findings reports (functional / hci / security / performance) ---------- */

function CategoryReport({ title, intro, categories, empty, extra }: { title: string; intro: string; categories: FindingCategory[]; empty: string; extra?: (scanId: string) => React.ReactNode }) {
  const id = useScanId()
  const state = useAsync(async () => (await Promise.all(categories.map((c) => api.getFindings(id, c)))).flat(), [id, categories.join(',')])
  return (
    <div className="stack" data-testid={`report-${categories[0]}`}>
      <Card title={title}>
        <p className="muted">{intro}</p>
        <Async state={state} lines={4}>
          {(findings) => <FindingGroups findings={findings} emptyText={empty} />}
        </Async>
      </Card>
      {extra?.(id)}
    </div>
  )
}

export const FunctionalReport = () => (
  <CategoryReport title="Functional testing" intro="Functional defects and runtime errors found in the application." categories={['functional', 'runtime_error']} empty="No functional findings were reported for this scan." />
)

export const HciReport = () => (
  <CategoryReport
    title="HCI and UX"
    intro="Measurable usability defects are listed separately from heuristic recommendations. Heuristic recommendations are suggestions, not confirmed defects."
    categories={['ux']}
    empty="No HCI/UX findings were reported for this scan."
  />
)

export const SecurityReport = () => (
  <CategoryReport
    title="Security analysis"
    intro="Confirmed issues are listed separately from potential weaknesses. A potential weakness is not a confirmed vulnerability."
    categories={['security']}
    empty="No security findings were reported for this scan."
  />
)

function primitive(v: unknown): string {
  if (v === null || v === undefined) return '—'
  if (typeof v === 'object') return JSON.stringify(v)
  return String(v)
}

function MetricsTable({ metrics }: { metrics: unknown[] }) {
  const rows = metrics.filter((m): m is Record<string, unknown> => typeof m === 'object' && m !== null)
  const cols = [...new Set(rows.flatMap((r) => Object.keys(r)))]
  if (!rows.length) return <EmptyState title="No metrics recorded">The performance run reported no metrics.</EmptyState>
  return (
    <div className="table-wrap">
      <table className="data" data-testid="metrics-table">
        <thead>
          <tr>
            {cols.map((c) => (
              <th key={c}>{humanize(c)}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i}>
              {cols.map((c) => (
                <td key={c}>{primitive(r[c])}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function PerformanceMetrics({ scanId }: { scanId: string }) {
  const state = useAsync(() => api.getPerformance(scanId), [scanId])
  return (
    <Card title="Measurements" testId="performance-metrics">
      <Async state={state}>
        {(p) =>
          p === null ? (
            <EmptyState title="No performance measurements">The performance module did not run for this scan, so no measurements exist.</EmptyState>
          ) : (
            <div className="stack">
              <MetricsTable metrics={p.metrics ?? []} />
              {p.environment && (
                <details>
                  <summary>Measurement environment</summary>
                  <pre className="scroll" tabIndex={0}>{JSON.stringify(p.environment, null, 2)}</pre>
                </details>
              )}
              {p.lab_vs_field !== null && p.lab_vs_field !== undefined && (
                <details>
                  <summary>Lab vs field data</summary>
                  <pre className="scroll" tabIndex={0}>{JSON.stringify(p.lab_vs_field, null, 2)}</pre>
                </details>
              )}
            </div>
          )
        }
      </Async>
    </Card>
  )
}

export const PerformanceReport = () => (
  <CategoryReport
    title="Performance"
    intro="Measured defects are listed separately from optimization opportunities, which are suggestions rather than confirmed defects."
    categories={['performance']}
    empty="No performance findings were reported for this scan."
    extra={(id) => <PerformanceMetrics scanId={id} />}
  />
)

/* ---------- AIBV ---------- */

export function AibvReport() {
  const id = useScanId()
  const state = useAsync(() => api.getValidation(id), [id])
  return (
    <div className="stack" data-testid="report-aibv">
      <Card title="AIBV validation">
        <div className="alert warn" data-testid="aibv-heuristic-note">
          <strong>Experimental heuristic.</strong> Test priority P(t) = G / (C(1 + N)) (gain, cost, attempts) is an experimental heuristic used to order validation tests. It is not proven optimal.
        </div>
        <div style={{ marginTop: 16 }}>
          <Async state={state} lines={4}>
            {(entries) =>
              entries.length === 0 ? (
                <EmptyState title="No validation results">AIBV has not validated any finding for this scan (the module may not have run).</EmptyState>
              ) : (
                <div className="stack">
                  {entries.map((e) => (
                    <article className="finding" key={e.finding_id} data-testid={`aibv-${e.finding_id}`}>
                      <div className="row between">
                        <h3 style={{ margin: 0 }}>{e.title}</h3>
                        <StatusBadge status={e.decision} testId="aibv-decision" />
                      </div>
                      <p className="small muted">
                        Evidence level: {primitive(e.evidence_level)} · Stop reason: {e.stop_reason ?? '—'} · Total cost: {fmtNum(e.total_cost)}
                      </p>
                      {e.tests?.length ? (
                        <div className="table-wrap">
                          <table className="data">
                            <thead>
                              <tr>
                                <th>Test</th>
                                <th>Phase</th>
                                <th>Gain</th>
                                <th>Cost</th>
                                <th>Attempts</th>
                                <th>Priority (experimental)</th>
                                <th>Outcome</th>
                              </tr>
                            </thead>
                            <tbody>
                              {e.tests.map((t) => (
                                <tr key={t.test_id}>
                                  <td>{t.description || t.test_id}</td>
                                  <td>{t.phase ?? '—'}</td>
                                  <td>{fmtNum(t.gain)}</td>
                                  <td>{fmtNum(t.cost)}</td>
                                  <td>{fmtNum(t.attempts)}</td>
                                  <td>{t.priority === null || t.priority === undefined ? '—' : Number(t.priority).toFixed(3)}</td>
                                  <td>{t.outcome ?? '—'}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      ) : (
                        <p className="muted small">No tests recorded.</p>
                      )}
                    </article>
                  ))}
                </div>
              )
            }
          </Async>
        </div>
      </Card>
    </div>
  )
}

/* ---------- Repair Center ---------- */

const ACTIVE = ['queued', 'running']
const words = (v: string): string[] | null => {
  const t = v.trim()
  return t ? t.split(/\s+/) : null
}

const FINAL_LABEL: Record<string, string> = {
  verified: 'Verified',
  partially_verified: 'Partially verified',
  failed: 'Failed',
  regression_detected: 'Regression detected',
  blocked: 'Blocked',
}
const finalTone = (s: string): 'ok' | 'warn' | 'bad' | 'neutral' => (s === 'verified' ? 'ok' : s === 'partially_verified' ? 'warn' : s === 'blocked' ? 'neutral' : 'bad')
const STAGE_TITLE: Record<string, string> = {
  eligibility: 'Eligibility (Repair Orchestrator)',
  code_analysis: 'Code analysis',
  baseline: 'Baseline on the unmodified code',
  patch_generation: 'Root cause + patch generation',
  patch_guard: 'Patch guard (static policy)',
  patch_review: 'Patch review',
  build_and_verification: 'Build + verification + regression',
}
const stageTitle = (id: string): string => {
  const [name, n] = id.split('#')
  return `${STAGE_TITLE[name] ?? humanize(name)}${n ? ` (attempt ${n})` : ''}`
}

function StageTimeline({ id, stages }: { id: string; stages: RepairStage[] }) {
  if (stages.length === 0) return null
  return (
    <ol className="small" style={{ margin: '8px 0', paddingLeft: 18 }} data-testid={`repair-stages-${id}`}>
      {stages.map((st, i) => (
        <li key={`${st.stage}-${i}`} data-testid={`repair-stage-${id}-${st.stage}`}>
          <Badge tone={st.status === 'done' ? 'ok' : st.status === 'failed' ? 'bad' : st.status === 'running' ? 'info' : 'neutral'}>{st.status}</Badge> <strong>{stageTitle(st.stage)}</strong>
          <span className="muted"> · {st.agent}{st.seconds !== null ? ` · ${st.seconds}s` : ''}</span>
          {st.summary && <div className="muted">{st.summary}</div>}
        </li>
      ))}
    </ol>
  )
}

function ComparisonTable({ id, c }: { id: string; c: RepairComparison }) {
  const yn = (v: boolean | null | undefined) => (v === null || v === undefined ? 'not run' : v ? 'yes' : 'no')
  return (
    <table className="table small" data-testid={`repair-comparison-${id}`}>
      <thead>
        <tr><th></th><th>Before the repair</th><th>After the repair</th></tr>
      </thead>
      <tbody>
        <tr><td>Original failure</td><td>reproduced on unmodified code: {yn(c.functional_before.reproduced_on_unmodified_code)}</td><td>fixed: {yn(c.functional_after.original_failure_fixed)}</td></tr>
        <tr><td>Existing tests</td><td>{c.functional_before.tests}</td><td>{c.functional_after.tests}</td></tr>
        <tr><td>Build</td><td>-</td><td>{yn(c.build)}</td></tr>
        <tr><td>Regression checks</td><td>validation: {c.validation_before ?? 'n/a'}</td><td>{yn(c.regression.ok)}{c.regression.warnings.length ? ` (${c.regression.warnings.join('; ')})` : ''}</td></tr>
        <tr><td>Remaining issues</td><td colSpan={2}>{c.remaining_issues.length ? c.remaining_issues.join('; ') : 'none reported'}</td></tr>
      </tbody>
    </table>
  )
}

function FinalBadge({ id, f, label }: { id: string; f: FinalStatus; label: string }) {
  return (
    <div data-testid={`repair-final-${id}`} className="row">
      <strong>{label}:</strong> <Badge tone={finalTone(f.status)}>{FINAL_LABEL[f.status] ?? f.status}</Badge>
      {f.reasons.length > 0 && <span className="muted small">{f.reasons.join('; ')}</span>}
    </div>
  )
}

function RepairCard({ repair: r, isSecurity, onChanged }: { repair: Repair; isSecurity: boolean; onChanged: () => void }) {
  const [pending, setPending] = useState<null | boolean>(null)
  const [secOk, setSecOk] = useState(false)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const decidable = r.status === 'proposed' || r.status === 'awaiting_approval'
  const active = ACTIVE.includes(r.status)

  const send = async () => {
    if (pending === null) return
    setBusy(true)
    setErr(null)
    try {
      await api.approveRepair(r.id, pending, pending && isSecurity ? secOk : undefined)
      setPending(null)
      setSecOk(false)
      onChanged()
    } catch (e) {
      setErr(errorMessage(e))
    } finally {
      setBusy(false)
    }
  }
  const act = async (fn: () => Promise<unknown>) => {
    setBusy(true)
    setErr(null)
    try {
      await fn()
      onChanged()
    } catch (e) {
      setErr(errorMessage(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <article className="finding" data-testid={`repair-${r.id}`}>
      <div className="row between">
        <h3 style={{ margin: 0 }}>{r.finding_title}</h3>
        <div className="row">
          {isSecurity && <Badge tone="warn">security change</Badge>}
          <StatusBadge status={r.status} testId={`repair-status-${r.id}`} />
          <Badge tone={r.approved_by_developer ? 'ok' : 'neutral'}>{r.approved_by_developer ? 'approved by developer' : 'not approved'}</Badge>
        </div>
      </div>
      <p className="muted small">
        Proposed {fmtDate(r.created_at)}
        {r.repair_branch ? ` · branch ${r.repair_branch}` : r.target_branch ? ` · target branch ${r.target_branch}` : ''}
      </p>
      {active && (
        <div className="alert info" data-testid={`repair-progress-${r.id}`}>
          {r.status === 'queued' ? 'Waiting for a worker…' : 'Running: cloning, localising the fault, proposing and independently verifying a patch (this can take several minutes).'}
          <div style={{ marginTop: 8 }}>
            <button type="button" className="btn small" disabled={busy} onClick={() => act(() => api.cancelRepair(r.id))} data-testid={`cancel-repair-${r.id}`}>
              Cancel
            </button>
          </div>
        </div>
      )}
      {r.reason && !active && (
        <div className={`alert ${r.status === 'awaiting_approval' || r.status === 'approved' || r.status === 'branch_published' || r.status === 'pull_request_created' ? 'info' : 'warn'}`} data-testid={`repair-reason-${r.id}`}>
          {r.reason}
        </div>
      )}
      {r.root_cause && (
        <p>
          <strong>Root cause:</strong> {r.root_cause}
        </p>
      )}
      {r.explanation && <p>{r.explanation}</p>}
      {r.suggestion && (
        <div className="alert info" data-testid={`repair-suggestion-${r.id}`}>
          <strong>Suggestion</strong>
          <p style={{ margin: '4px 0 0', whiteSpace: 'pre-wrap' }}>{r.suggestion}</p>
        </div>
      )}
      {r.attempts && r.attempts.length > 0 && (
        <p className="small muted" data-testid={`repair-attempts-${r.id}`}>
          Attempts: {r.attempts.map((a) => `#${a.attempt} ${humanize(a.outcome ?? 'unknown')}`).join(' · ')}
        </p>
      )}
      {r.stages && r.stages.length > 0 && <StageTimeline id={r.id} stages={r.stages} />}
      {r.patch_review && (
        <div className="alert info small" data-testid={`repair-review-${r.id}`}>
          <strong>Patch review:</strong>{' '}
          {r.patch_review.state === 'reviewed' ? `${r.patch_review.verdict}${r.patch_review.expected_impact ? ` · expected impact: ${r.patch_review.expected_impact}` : ''}` : `reviewer unavailable (${r.patch_review.reason ?? 'no detail'}); independent verification is the only gate`}
          {r.patch_review.side_effects && r.patch_review.side_effects.length > 0 && <div>Possible side effects: {r.patch_review.side_effects.join('; ')}</div>}
          {r.patch_review.notes && <div>{r.patch_review.notes}</div>}
        </div>
      )}
      {r.changed_files && r.changed_files.length > 0 && <p className="small">Changed files: {r.changed_files.join(', ')}</p>}
      {!active && (
        <div style={{ margin: '12px 0' }}>
          {r.diff ? (
            <DiffView diff={r.diff} testId={`diff-${r.id}`} />
          ) : (
            <p className="muted small" data-testid={`no-diff-${r.id}`}>
              No code diff: no patch was produced (see the reason and suggestion above).
            </p>
          )}
        </div>
      )}
      {r.verification && (
        <p className="small" data-testid={`repair-verified-${r.id}`}>
          Independent verification: <strong>{r.verification.verdict ?? (r.verification.fixed ? 'verified' : 'not verified')}</strong>
          {r.verification.notes ? ` — ${r.verification.notes}` : ''}
        </p>
      )}
      {r.final && <FinalBadge id={r.id} f={r.final} label="Verification result" />}
      {r.comparison && <ComparisonTable id={r.id} c={r.comparison} />}
      {r.reverification && r.reverification.state !== 'done' && (
        <div className="alert info" data-testid={`repair-reverify-progress-${r.id}`}>Verification after approval is {r.reverification.state}: clean baseline, build, original failure, tests and regression checks are re-run…</div>
      )}
      {r.reverification?.state === 'done' && r.reverification.final && <FinalBadge id={`${r.id}-after`} f={r.reverification.final} label="Verification after approval" />}
      {decidable && (
        <div className="row">
          <button type="button" className="btn primary" onClick={() => setPending(true)} data-testid={`approve-repair-${r.id}`}>
            Approve repair
          </button>
          <button type="button" className="btn" onClick={() => setPending(false)} data-testid={`reject-repair-${r.id}`}>
            Reject
          </button>
        </div>
      )}
      {(r.status === 'approved' || r.status === 'awaiting_approval') && r.workspace_available && (
        <div className="row" style={{ marginBottom: 8 }}>
          {r.status === 'approved' && (
            <button type="button" className="btn" disabled={busy || r.reverification?.state === 'queued' || r.reverification?.state === 'running'} onClick={() => act(() => api.verifyRepair(r.id))} data-testid={`verify-repair-${r.id}`}>
              Start verification
            </button>
          )}
          <button type="button" className="btn" disabled={busy} onClick={() => act(() => api.discardRepair(r.id))} data-testid={`discard-repair-${r.id}`}>
            Discard patch (rollback)
          </button>
          <span className="muted small">Discarding deletes the temporary clone. Your repository was never modified.</span>
        </div>
      )}
      {r.status === 'approved' && (
        <div className="row">
          <button type="button" className="btn primary" disabled={busy} onClick={() => act(() => api.publishRepairBranch(r.id))} data-testid={`publish-repair-${r.id}`}>
            Publish as a new branch
          </button>
          <span className="muted small">Creates a new branch only. Nothing is merged or deployed.</span>
        </div>
      )}
      {r.status === 'branch_published' && (
        <div className="row">
          <span className="small" data-testid={`repair-published-${r.id}`}>Branch published: {r.publication?.branch}</span>
          {r.source?.kind === 'github' && (
            <button type="button" className="btn" disabled={busy} onClick={() => act(() => api.openRepairPullRequest(r.id))} data-testid={`pr-repair-${r.id}`}>
              Open draft pull request
            </button>
          )}
        </div>
      )}
      {r.status === 'pull_request_created' && r.publication?.pull_request && (
        <p className="small" data-testid={`repair-pr-${r.id}`}>
          Draft pull request #{r.publication.pull_request.number}: {r.publication.pull_request.url}
        </p>
      )}
      {err && !pending && (
        <div className="alert bad" role="alert" data-testid="repair-action-error">
          {err}
        </div>
      )}
      {pending !== null && (
        <ConfirmDialog
          title={pending ? 'Record approval for this repair?' : 'Reject this repair?'}
          confirmLabel={pending ? 'Record approval' : 'Reject repair'}
          danger={!pending}
          busy={busy}
          confirmDisabled={pending && isSecurity && !secOk}
          onConfirm={send}
          onCancel={() => {
            setPending(null)
            setErr(null)
          }}
        >
          <p>
            This records your decision only. <strong>Auto Detect & Fix does not merge or deploy anything.</strong> Approving a verified patch lets you publish it as a new branch; applying it to your code remains your responsibility.
          </p>
          {pending && isSecurity && (
            <label className="check">
              <input type="checkbox" checked={secOk} onChange={(e) => setSecOk(e.target.checked)} data-testid={`security-approval-${r.id}`} />
              <span>I have reviewed this security-relevant change and explicitly approve it.</span>
            </label>
          )}
          {err && (
            <div className="alert bad" role="alert" data-testid="approve-error">
              {err}
            </div>
          )}
        </ConfirmDialog>
      )}
    </article>
  )
}

function CreateRepairRow({ finding, canRun, onCreated }: { finding: Finding; canRun: boolean; onCreated: () => void }) {
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [open, setOpen] = useState(false)
  const [kind, setKind] = useState<'local' | 'github'>('local')
  const [location, setLocation] = useState('')
  const [branch, setBranch] = useState('')
  const [build, setBuild] = useState('npm run build')
  const [test, setTest] = useState('npm test')
  const [start, setStart] = useState('npm start')
  const [ready, setReady] = useState('/health')
  const [attest, setAttest] = useState(false)
  const [secOk, setSecOk] = useState(false)
  const isSecurity = finding.category === 'security'

  const run = async (fn: () => Promise<unknown>) => {
    setBusy(true)
    setErr(null)
    try {
      await fn()
      onCreated()
    } catch (e) {
      setErr(errorMessage(e))
    } finally {
      setBusy(false)
    }
  }
  const suggestions = () => run(() => api.createRepair(finding.id))
  const automatic = () =>
    run(() =>
      api.createRepair(finding.id, {
        source: { kind, ...(kind === 'local' ? { path: location.trim() } : { repo: location.trim() }), ...(branch.trim() ? { base_branch: branch.trim() } : {}) },
        app: { build_command: words(build), test_command: words(test), start_command: words(start), ready_path: ready.trim() || '/' },
        attestation: attest,
        security_change_approved: isSecurity ? secOk : false,
      }),
    )
  return (
    <li data-testid={`eligible-${finding.id}`}>
      <div className="row between">
        <span>
          {finding.title} <Badge>{humanize(finding.category)}</Badge>
        </span>
        <div className="row">
          <button type="button" className="btn small" onClick={suggestions} disabled={busy} data-testid={`create-repair-${finding.id}`}>
            {busy ? 'Working…' : 'Suggestions only'}
          </button>
          <button type="button" className="btn small primary" onClick={() => setOpen(!open)} disabled={!canRun} title={canRun ? undefined : 'Automatic repair is not available on this deployment (see the notice above)'} data-testid={`open-auto-repair-${finding.id}`}>
            Automatic repair…
          </button>
        </div>
      </div>
      {open && canRun && (
        <div className="stack" style={{ marginTop: 12 }} data-testid={`auto-repair-form-${finding.id}`}>
          <label className="field">
            <span>Repository</span>
            <select value={kind} onChange={(e) => setKind(e.target.value as 'local' | 'github')} data-testid={`repair-kind-${finding.id}`}>
              <option value="local">Local path on the server</option>
              <option value="github">GitHub (owner/name)</option>
            </select>
          </label>
          <label className="field">
            <span>{kind === 'local' ? 'Absolute path' : 'owner/name'}</span>
            <input value={location} onChange={(e) => setLocation(e.target.value)} placeholder={kind === 'local' ? 'D:\\projects\\shop' : 'acme/shop'} data-testid={`repair-location-${finding.id}`} />
          </label>
          <label className="field">
            <span>Base branch (optional)</span>
            <input value={branch} onChange={(e) => setBranch(e.target.value)} placeholder="main" />
          </label>
          <label className="field">
            <span>Build command</span>
            <input value={build} onChange={(e) => setBuild(e.target.value)} />
          </label>
          <label className="field">
            <span>Test command</span>
            <input value={test} onChange={(e) => setTest(e.target.value)} />
          </label>
          <label className="field">
            <span>Start command (PORT is provided)</span>
            <input value={start} onChange={(e) => setStart(e.target.value)} />
          </label>
          <label className="field">
            <span>Readiness path</span>
            <input value={ready} onChange={(e) => setReady(e.target.value)} />
          </label>
          <p className="muted small">Commands run without a shell inside the verification sandbox. The repository must be on the server&apos;s authorised list; the original branch is never modified.</p>
          <label className="check">
            <input type="checkbox" checked={attest} onChange={(e) => setAttest(e.target.checked)} data-testid={`repair-attest-${finding.id}`} />
            <span>I am authorised to modify this repository.</span>
          </label>
          {isSecurity && (
            <label className="check">
              <input type="checkbox" checked={secOk} onChange={(e) => setSecOk(e.target.checked)} data-testid={`repair-secok-${finding.id}`} />
              <span>I approve a security-relevant change to this code.</span>
            </label>
          )}
          <div>
            <button type="button" className="btn primary" onClick={automatic} disabled={busy || !attest || !location.trim() || (isSecurity && !secOk)} data-testid={`start-auto-repair-${finding.id}`}>
              {busy ? 'Starting…' : 'Start automatic repair'}
            </button>
          </div>
        </div>
      )}
      {err && (
        <span className="small" style={{ color: 'var(--bad-fg)', display: 'block' }} role="alert" data-testid={`repair-start-error-${finding.id}`}>
          {err}
        </span>
      )}
    </li>
  )
}

export function RepairCenter() {
  const id = useScanId()
  const repairs = useAsync(() => api.getRepairs(id), [id])
  const findings = useAsync(() => api.getFindings(id), [id])
  const caps = useAsync(() => api.getCapabilities(), [])
  const reload = () => {
    repairs.reload()
    findings.reload()
  }
  const readiness = useAsync(() => api.repairReadiness(id), [id])
  const history = useAsync(() => api.repairHistory(), [])
  const anyActive = (repairs.data ?? []).some((r) => ACTIVE.includes(r.status) || r.reverification?.state === 'queued' || r.reverification?.state === 'running')
  const reloadRepairs = repairs.reload
  useEffect(() => {
    if (!anyActive) return
    const t = setInterval(reloadRepairs, 4000)
    return () => clearInterval(t)
  }, [anyActive, reloadRepairs])
  const category = new Map((findings.data ?? []).map((f) => [f.id, f.category]))
  const busyStatuses = ['queued', 'running', 'awaiting_approval', 'approved', 'proposed']
  const withRepair = new Set((repairs.data ?? []).filter((r) => busyStatuses.includes(r.status)).map((f) => f.finding_id))
  const eligible = (findings.data ?? []).filter((f) => f.repair_eligible && !withRepair.has(f.id))
  const cap = caps.data?.integrations.repair
  const canRun = !!cap?.available

  return (
    <div className="stack" data-testid="report-repairs">
      <div className="alert warn" data-testid="no-auto-merge">
        <strong>Nothing is merged or deployed automatically.</strong> A verified repair is a candidate patch on a new branch. Approving it records your decision and lets you publish that branch; merging and deploying is always done by a developer.
      </div>
      {cap && !cap.available && (
        <div className="alert info" data-testid="repair-unavailable">
          <strong>Automatic repair is not available on this deployment:</strong> {cap.problems.join('; ')}. Suggestions still work.
        </div>
      )}
      <Async state={readiness} lines={2}>
        {(rd) => (
          <Card title="Repair readiness (dependency chain)">
            <p className="muted small" data-testid="repair-chain">{rd.chain}</p>
            <ul className="stack" style={{ listStyle: 'none', padding: 0, margin: 0 }} data-testid="repair-readiness">
              {rd.steps.map((st) => (
                <li key={st.id} data-testid={`readiness-${st.id}`}>
                  <Badge tone={st.state === 'done' ? 'ok' : st.state === 'blocked' ? 'bad' : 'warn'}>{st.state === 'done' ? 'ready' : humanize(st.state)}</Badge> <strong>{st.label}</strong>
                  {st.detail && <span className="muted small"> · {st.detail}</span>}
                  {st.action && st.action.agents && (
                    <div className="small">
                      <Link to="/app/new-scan" data-testid={`readiness-action-${st.id}`}>{st.action.label}</Link> (target: {st.action.target})
                    </div>
                  )}
                  {st.action && !st.action.agents && <div className="muted small">{st.action.label}</div>}
                </li>
              ))}
            </ul>
          </Card>
        )}
      </Async>
      {eligible.length > 0 && (
        <Card title="Findings eligible for a repair">
          <ul className="stack" style={{ listStyle: 'none', padding: 0, margin: 0 }}>
            {eligible.map((f) => (
              <CreateRepairRow key={f.id} finding={f} canRun={canRun} onCreated={reload} />
            ))}
          </ul>
        </Card>
      )}
      <Card title="Repair Center">
        <Async state={repairs} lines={4}>
          {(list) =>
            list.length === 0 ? (
              <EmptyState title="No repair proposals">No repair has been proposed for this scan yet.</EmptyState>
            ) : (
              <div className="stack">
                {list.map((r) => (
                  <RepairCard key={r.id} repair={r} isSecurity={category.get(r.finding_id) === 'security'} onChanged={reload} />
                ))}
              </div>
            )
          }
        </Async>
      </Card>
      <Card title="Repair history">
        <Async state={history} lines={2}>
          {(rows) =>
            rows.length === 0 ? (
              <p className="muted small">No repairs yet.</p>
            ) : (
              <table className="table small" data-testid="repair-history">
                <thead>
                  <tr><th>When</th><th>Finding</th><th>Status</th><th>Verification</th><th>Files</th></tr>
                </thead>
                <tbody>
                  {rows.map((h) => (
                    <tr key={h.id} data-testid={`history-repair-${h.id}`}>
                      <td>{fmtDate(h.created_at)}</td>
                      <td>{h.finding_title}</td>
                      <td>{humanize(h.status)}</td>
                      <td>{h.final_status ? (FINAL_LABEL[h.final_status] ?? h.final_status) : 'not verified'}</td>
                      <td>{h.changed_files.join(', ') || '-'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )
          }
        </Async>
      </Card>
    </div>
  )
}

/* ---------- Verification ---------- */

export function VerificationReport() {
  const id = useScanId()
  const repairs = useAsync(() => api.getRepairs(id), [id])
  return (
    <div className="stack" data-testid="report-verification">
      <Card title="Verification of repairs">
        <p className="muted">Verification re-tests a repair and reports whether the issue is fixed and whether regressions were found.</p>
        <Async state={repairs} lines={3}>
          {(list) =>
            list.length === 0 ? (
              <EmptyState title="No repairs to verify">There are no repair proposals for this scan, so nothing has been verified.</EmptyState>
            ) : (
              <div className="stack">
                {list.map((r) => (
                  <article className="finding" key={r.id} data-testid={`verification-${r.id}`}>
                    <div className="row between">
                      <h3 style={{ margin: 0 }}>{r.finding_title}</h3>
                      <StatusBadge status={r.status} />
                    </div>
                    {r.verification ? (
                      <div style={{ margin: '12px 0 0' }}>
                        <div className="row">
                          <strong>Fixed:</strong>
                          <Badge tone={r.verification.fixed === true ? 'ok' : r.verification.fixed === false ? 'bad' : 'neutral'} testId="verification-fixed">
                            {r.verification.fixed === null || r.verification.fixed === undefined ? 'unknown' : r.verification.fixed ? 'yes' : 'no'}
                          </Badge>
                        </div>
                        <div className="row">
                          <strong>Regressions found:</strong>
                          <Badge
                            tone={r.verification.regressions_found === null || r.verification.regressions_found === undefined ? 'neutral' : r.verification.regressions_found ? 'bad' : 'ok'}
                            testId="verification-regressions"
                          >
                            {r.verification.regressions_found === null || r.verification.regressions_found === undefined ? 'unknown' : typeof r.verification.regressions_found === 'number' ? String(r.verification.regressions_found) : r.verification.regressions_found ? 'yes' : 'none'}
                          </Badge>
                        </div>
                        {r.verification.verdict && (
                          <div className="row">
                            <strong>Verdict:</strong> <Badge tone={r.verification.verdict === 'verified' ? 'ok' : 'bad'}>{r.verification.verdict}</Badge>
                          </div>
                        )}
                        {r.final && <FinalBadge id={`v-${r.id}`} f={r.final} label="Final status" />}
                        {r.reverification?.state === 'done' && r.reverification.final && <FinalBadge id={`v-${r.id}-after`} f={r.reverification.final} label="After approval" />}
                        {r.comparison && <ComparisonTable id={`v-${r.id}`} c={r.comparison} />}
                        {r.verification.notes && <p>{r.verification.notes}</p>}
                        <p className="muted small">Verified {fmtDate(r.verification.created_at)}</p>
                      </div>
                    ) : (
                      <p className="muted small" data-testid={`not-verified-${r.id}`}>Not verified yet.</p>
                    )}
                  </article>
                ))}
              </div>
            )
          }
        </Async>
      </Card>
    </div>
  )
}
