import { useEffect, useRef } from 'react'
import { Badge } from './Badge'
import type { Tone } from './Badge'
import { Card } from './Card'
import type { CrewAgent, CrewAnalysis, CrewResult, CrewState, CrewTraceItem, SafeScanReport } from '../types/api'

const AGENT_TONE: Record<CrewAgent['status'], Tone> = { waiting: 'neutral', working: 'info', done: 'ok', failed: 'bad', skipped: 'neutral' }
const AGENT_TEXT: Record<CrewAgent['status'], string> = { waiting: 'waiting', working: 'working…', done: 'done', failed: 'failed', skipped: 'not run' }
const KIND_TEXT: Record<CrewTraceItem['kind'], string> = { think: 'thinks', model: 'model call', tool: 'uses tool', decision: 'decides', rejected: 'REJECTED', error: 'problem' }
const KIND_TONE: Record<CrewTraceItem['kind'], Tone> = { think: 'neutral', model: 'neutral', tool: 'info', decision: 'ok', rejected: 'warn', error: 'bad' }
const CONF_TONE: Record<CrewAnalysis['confidence'], Tone> = { high: 'ok', medium: 'warn', low: 'neutral' }
const VERDICT_TEXT: Record<CrewAnalysis['verdict'], string> = { accepted: 'checked by the Skeptic: accepted', weakened: 'Skeptic: weakened', not_reviewed: 'NOT reviewed by the Skeptic', pending: 'pending review' }

/** The block shown under a finding when the AI crew wrote an analysis for it. Always labelled as AI, never mixed into the catalogue text. */
export function AiAnalysis({ a }: { a: CrewAnalysis | null | undefined }) {
  if (!a) return null
  return (
    <div className="stack" style={{ gap: 4, border: '1px solid var(--border, #d0d7de)', borderLeft: '3px solid #6f42c1', borderRadius: 6, padding: '6px 10px' }} data-testid={`ai-analysis-${a.finding_id}`}>
      <div className="row">
        <strong className="small">AI analysis for this site</strong>
        <Badge tone={CONF_TONE[a.confidence]} title="How directly the cited evidence shows the cause">confidence: {a.confidence}</Badge>
        <span className="muted small">{VERDICT_TEXT[a.verdict]}</span>
      </div>
      <p className="small" style={{ margin: 0 }}><strong>Likely root cause:</strong> {a.root_cause}</p>
      <p className="small" style={{ margin: 0 }}><strong>Impact:</strong> {a.impact}</p>
      <p className="small" style={{ margin: 0 }}><strong>Fix:</strong> {a.fix}</p>
      {a.code && <pre className="small" style={{ margin: 0, whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{a.code}</pre>}
      {a.skeptic_note && <p className="small muted" style={{ margin: 0 }}>Skeptic: {a.skeptic_note}</p>}
      <details>
        <summary className="small">Evidence this analysis relies on ({a.evidence_refs.length})</summary>
        <ul className="small" style={{ margin: 0, paddingLeft: 18, wordBreak: 'break-word' }}>
          {a.evidence_refs.map((r) => <li key={r}><code>{r}</code>: {a.evidence[r]}</li>)}
        </ul>
      </details>
    </div>
  )
}

function TraceLine({ t }: { t: CrewTraceItem }) {
  return (
    <li style={{ display: 'flex', gap: 8, alignItems: 'baseline', padding: '2px 0' }} data-testid={`crew-trace-${t.n}`}>
      <span className="muted small" style={{ minWidth: 44, textAlign: 'right' }}>{t.t.toFixed(1)}s</span>
      <strong className="small" style={{ minWidth: 92 }}>{t.agent}</strong>
      <span style={{ minWidth: 92 }}><Badge tone={KIND_TONE[t.kind]}>{KIND_TEXT[t.kind]}</Badge></span>
      <span className="small" style={{ wordBreak: 'break-word' }}>
        {t.text}
        {t.result && t.kind === 'tool' && <span className="muted"> → {t.result}</span>}
        {t.tokens ? <span className="muted"> ({t.tokens} tokens)</span> : null}
      </span>
    </li>
  )
}

function CrewBody({ crew, agents, trace, running }: { crew: CrewResult | null; agents: CrewAgent[]; trace: CrewTraceItem[]; running: boolean }) {
  const box = useRef<HTMLUListElement | null>(null)
  useEffect(() => {
    const el = box.current
    if (el && running && typeof el.scrollTo === 'function') el.scrollTo({ top: el.scrollHeight })
  }, [trace.length, running])
  return (
    <>
      <ul className="stack" style={{ listStyle: 'none', margin: 0, padding: 0 }} data-testid="crew-agents">
        {agents.map((a) => (
          <li key={a.id} className="row" data-testid={`crew-agent-${a.id}`}>
            <strong style={{ minWidth: 100 }}>{a.name}</strong>
            <Badge tone={AGENT_TONE[a.status]}>{AGENT_TEXT[a.status]}</Badge>
            <span className="muted small">{a.steps} step{a.steps === 1 ? '' : 's'}{a.note ? ` · ${a.note}` : ''}</span>
            <span className="muted small" style={{ flexBasis: '100%' }}>{a.role}</span>
          </li>
        ))}
      </ul>
      {crew?.brief && (
        <div className="stack" style={{ gap: 6 }} data-testid="crew-brief">
          {crew.brief.headline && <p style={{ margin: 0 }}><strong>{crew.brief.headline}</strong></p>}
          <ol style={{ margin: 0, paddingLeft: 18 }}>
            {crew.brief.actions.map((x) => (
              <li key={x.title} className="small"><strong>{x.title}</strong> <Badge tone="neutral">{x.effort}</Badge>: {x.why} <span className="muted">({x.finding_ids.join(', ')})</span></li>
            ))}
          </ol>
          {crew.brief.limits && <p className="small muted" style={{ margin: 0 }}>{crew.brief.limits}</p>}
        </div>
      )}
      {crew && crew.status !== 'unavailable' && (
        <p className="small" style={{ margin: 0 }} data-testid="crew-counts">
          <strong>{crew.counts.kept}</strong> analyses kept ({crew.counts.accepted} accepted, {crew.counts.weakened} weakened) · <strong>{crew.counts.rejected}</strong> rejected · {crew.tool_reads} page(s) read by the Investigator
          {crew.usage ? ` · ${crew.usage.requests} model calls, ${crew.usage.total_tokens.toLocaleString()} tokens (${crew.usage.model})` : ''} · {crew.seconds.toFixed(0)} s
        </p>
      )}
      {crew?.graph && (
        <p className="small" style={{ margin: 0 }} data-testid="crew-graph">
          <strong>LangGraph path:</strong> {crew.graph.path.join(' → ')}
          {crew.revised && crew.revised.length > 0 ? ` · ${crew.revised.length} claim(s) sent back to the Investigator after an objection (${crew.revised.filter((r) => r.outcome.startsWith('kept')).length} survived the rewrite)` : ''}
        </p>
      )}
      {crew?.model_switches && crew.model_switches.length > 0 && (
        <div className="alert warn" data-testid="crew-switch">
          The main model could not answer ({crew.model_switches[0].why}), so the agents moved to <strong>{crew.model_switches[crew.model_switches.length - 1].to}</strong> for the rest of this run.
        </div>
      )}
      {crew && crew.rejected.length > 0 && (
        <details open data-testid="crew-rejected">
          <summary className="small"><strong>Claims the crew threw away ({crew.rejected.length})</strong>: shows the checks are real</summary>
          <ul className="small" style={{ margin: 0, paddingLeft: 18 }}>
            {crew.rejected.map((r, i) => <li key={`${r.finding_id}-${i}`}><code>{r.finding_id}</code> <Badge tone="warn">{r.stage}</Badge> {r.reason}</li>)}
          </ul>
        </details>
      )}
      <details open={running || trace.length <= 40} data-testid="crew-trace">
        <summary className="small"><strong>Live trace: what every agent did ({trace.length} step{trace.length === 1 ? '' : 's'})</strong></summary>
        <ul ref={box} style={{ listStyle: 'none', margin: '4px 0 0', padding: 0, maxHeight: 340, overflowY: 'auto' }}>
          {trace.map((t) => <TraceLine key={t.n} t={t} />)}
          {trace.length === 0 && <li className="muted small">Waiting for the first agent…</li>}
        </ul>
      </details>
      {crew && <p className="small muted" style={{ margin: 0 }}>{crew.limit}</p>}
    </>
  )
}

/** The AI crew card: live while it runs, the stored result afterwards. `state` is the live poll result, `stored` what the scan saved. */
export function AgentCrewCard({ state, stored, busy, error, onRun, onStop, report }: { state: CrewState | null; stored?: CrewResult; busy: boolean; error: string | null; onRun: () => void; onStop: () => void; report: SafeScanReport }) {
  const crew = state?.crew ?? stored ?? null
  const agents = state?.agents?.length ? state.agents : (crew?.agents ?? [])
  const trace = state ? state.trace : (crew?.trace ?? [])
  const status = state?.status ?? crew?.status ?? 'none'
  const running = busy || status === 'running'
  const hasFindings = report.findings.length > 0
  return (
    <div id="safe-anchor-crew">
      <Card title="AI agent crew" testId="safe-crew">
        <p className="muted small" style={{ marginTop: 0 }}>
          Four AI agents work on the finished scan, one after another. The <strong>Planner</strong> decides what matters most. The <strong>Investigator</strong> picks tools step by step (it can re-read pages and look at evidence) and writes a cause and fix for this site. The <strong>Skeptic</strong> then tries to break every claim, and the <strong>Reporter</strong> orders the fixes. Anything the evidence does not support is thrown away and listed below. AI output can still be wrong: it is always labelled and always shows its evidence.
        </p>
        {error && <div className="alert bad" role="alert" data-testid="crew-error">{error}</div>}
        {status === 'unavailable' && <div className="alert warn" data-testid="crew-unavailable">The AI agents could not run: {state?.reason ?? crew?.reason ?? 'no AI model is available'}. The rule-based report above is complete without them.</div>}
        {status === 'failed' && <div className="alert bad" data-testid="crew-failed">The AI crew failed: {state?.reason ?? crew?.reason}. The rule-based report is unchanged.</div>}
        {status === 'partial' && <div className="alert warn" data-testid="crew-partial">Some agents could not finish ({state?.reason ?? crew?.reason}). Only what finished is shown.</div>}
        {status === 'cancelled' && <div className="alert warn">The AI crew was stopped.</div>}
        {(status !== 'none' || agents.length > 0) && <CrewBody crew={crew} agents={agents} trace={trace} running={running} />}
        {status === 'none' && !busy && <p className="muted small" data-testid="crew-none">The AI agents have not run for this scan yet.</p>}
        <div className="row">
          {running ? (
            <button type="button" className="btn" onClick={onStop} data-testid="crew-stop">Stop the AI agents</button>
          ) : (
            <button type="button" className="btn" onClick={onRun} disabled={!hasFindings} data-testid="crew-run">{status === 'none' ? 'Run the AI agents' : 'Run the AI agents again'}</button>
          )}
        </div>
      </Card>
    </div>
  )
}
