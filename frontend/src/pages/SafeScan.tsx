import { useRef, useState } from 'react'
import { Async } from '../components/Async'
import { Badge, SeverityBadge, type Tone } from '../components/Badge'
import { AgentCrewCard, AiAnalysis } from '../components/AgentCrew'
import { Card } from '../components/Card'
import { DiffView } from '../components/DiffView'
import { IssueViewer, ViewerContext, useViewer, type ViewerTarget } from '../components/IssueViewer'
import { EmptyState } from '../components/EmptyState'
import { ApiError, api, errorMessage } from '../lib/api'
import { fmtDate } from '../lib/format'
import { LEVEL_TEXT, SECTIONS, shortPath } from '../lib/plain'
import { downloadReport, downloadReportPdf } from '../lib/reportHtml'
import { DelayChart, DesignExamples, EvidenceView, FixFirstCard, HeatmapCard, LocationList, SeverityBar, TechCard } from '../components/SafeScanViews'
import { useAsync } from '../lib/hooks'
import type { VisitorSafety, CrewState, LiveFixes, DeepSection, PipelineStage, RepairOutcome, DesignFinding, DesignReview, DesignShot, SafeAgent, SafeJob, LiveCoverage, RetestItem, SafeFinding, SafeFindingCategory, SafeScan, SafeScanReport } from '../types/api'

const LEVEL = LEVEL_TEXT

type CardKey = SafeFindingCategory | 'design'
const SCORE_NAME: Record<CardKey, string> = { trust: 'Trust', security: 'Security', privacy: 'Privacy & data', performance: 'Performance', accessibility: 'Accessibility', content: 'Content', usability: 'Usability', design: 'Design & UX' }
const CLASS_LABEL: Record<DesignFinding['class'], { title: string; hint: string; tone: Tone }> = {
  measurable_defect: { title: 'Measured defects', hint: 'Measured in a real browser against a cited rule (mostly WCAG). Repeatable.', tone: 'bad' },
  heuristic_recommendation: { title: 'Design observations', hint: 'Rule-based or expert-style opinions. Useful hints, not proof of a problem.', tone: 'warn' },
  uncertain: { title: 'Could not be decided', hint: 'The scan could not measure these reliably. Check them by hand.', tone: 'neutral' },
}

function tone(items: { severity: string }[]): Tone {
  if (items.some((i) => i.severity === 'high' || i.severity === 'critical')) return 'bad'
  if (items.some((i) => i.severity === 'medium')) return 'warn'
  return counted(items).length > 0 ? 'neutral' : 'ok'
}
function counted<T extends { severity: string }>(items: T[]): T[] {
  return items.filter((i) => i.severity !== 'info')
}

function Score({ id, items, pending }: { id: CardKey; items: { severity: string }[] | null; pending?: string }) {
  const go = () => {
    const el = document.getElementById(`safe-anchor-${id}`)
    if (el && typeof el.scrollIntoView === 'function') el.scrollIntoView({ behavior: 'smooth', block: 'start' })
  }
  const n = items ? counted(items).length : null
  return (
    <button type="button" className={`score ${items ? tone(items) : ''}`} onClick={go} data-testid={`safe-score-${id}`}>
      <div className="name">{SCORE_NAME[id]}</div>
      <div className="big">{n === null ? '…' : n}</div>
      <div className="sub">{n === null ? pending : n === 0 ? 'nothing found' : `issue${n === 1 ? '' : 's'} to review`}</div>
    </button>
  )
}

function DesignRow({ f, i, shot }: { f: DesignFinding; i: number; shot?: DesignShot | null }) {
  return (
    <li className="stack finding-item" data-sev={f.severity} style={{ gap: 4 }} data-testid={`safe-design-finding-${i}`}>
      <div className="row">
        <SeverityBadge severity={f.severity} />
        <strong>{f.title}</strong>
      </div>
      <p className="muted small" style={{ margin: 0 }}>{f.detail}</p>
      <p className="small" style={{ margin: 0 }}>
        <span className="muted">Seen at:</span> {f.viewports.join(', ')}
        {f.rule ? <> · <span className="muted">Rule:</span> {f.rule}</> : null}
      </p>
      <DesignExamples f={f} />
      {shot && (
        <figure style={{ margin: '4px 0' }} data-testid={`safe-design-shot-${i}`}>
          <img src={shot.image} alt={`${f.title}: the affected part of the page, outlined in red`} style={{ maxWidth: '100%', border: '1px solid var(--border, #ddd)', borderRadius: 6 }} />
          <figcaption className="muted small">Red boxes = examples of where the problem is ({shot.viewport} width). Shown now only; not saved.</figcaption>
        </figure>
      )}
      {f.fix && <p className="small" style={{ margin: 0 }}><strong>Suggested fix:</strong> {f.fix}</p>}
      {f.selector && (
        <details>
          <summary className="small">Technical detail (for developers)</summary>
          <p className="mono small">Element: {f.selector}</p>
        </details>
      )}
    </li>
  )
}

const SHOWN = 6

function DesignGroup({ k, rows, all, shots }: { k: DesignFinding['class']; rows: DesignFinding[]; all: DesignFinding[]; shots?: (DesignShot | null)[] }) {
  const [open, setOpen] = useState(false)
  const shown = open ? rows : rows.slice(0, SHOWN)
  return (
    <div data-testid={`safe-design-group-${k}`}>
      <div className="row">
        <h3 style={{ fontSize: 15, margin: 0 }}>{CLASS_LABEL[k].title} ({rows.length})</h3>
        <span className="muted small">{CLASS_LABEL[k].hint}</span>
      </div>
      <ul className="stack" style={{ listStyle: 'none', margin: '8px 0 0', padding: 0 }}>
        {shown.map((f) => <DesignRow key={`${f.check_id}-${f.page}-${f.selector}-${f.title}`} f={f} i={all.indexOf(f)} shot={shots?.[all.indexOf(f)]} />)}
      </ul>
      {rows.length > SHOWN && (
        <button type="button" className="btn small" style={{ marginTop: 8 }} onClick={() => setOpen((o) => !o)} data-testid={`safe-design-toggle-${k}`}>
          {open ? 'Show fewer' : `Show all ${rows.length}`}
        </button>
      )}
    </div>
  )
}

function BrowserCard({ r, busy, error, onRun }: { r: SafeScanReport; busy: boolean; error: string | null; onRun: () => void }) {
  const b = r.browser
  return (
    <div id="safe-anchor-browser">
      <Card title={`Rendered page check${b ? ` (${b.pages.length} pages)` : ''}`} testId="safe-browser">
        <p className="muted small" style={{ marginTop: 0 }}>
          Pages are opened in a real browser with JavaScript on, to record script errors, files that failed to load, images that did not appear, and pages whose content only exists after scripts ran. Nothing is clicked, typed or submitted. What it finds is added to the lists above under “Usability &amp; navigation”.
        </p>
        {busy && <p data-testid="safe-browser-running" className="muted">Opening the pages in a browser. This can take a minute or two…</p>}
        {error && <div className="alert bad" role="alert" data-testid="safe-browser-error">{error}</div>}
        {!b && !busy && <button type="button" className="btn" onClick={onRun} data-testid="safe-browser-run">Run rendered page check</button>}
        {b && (
          <div className="stack">
            <p className="small" style={{ margin: 0 }} data-testid="safe-browser-meta">
              {b.pages.length} page{b.pages.length === 1 ? '' : 's'} opened in {b.seconds.toFixed(0)} s.
              {b.js_links_total > 0 ? ` ${b.js_links_total} same-site address(es) exist only after JavaScript ran; they were listed but not crawled.` : ''}
              {b.skipped.length > 0 ? ` ${b.skipped.length} page(s) were not opened (${b.skipped[0].reason}).` : ''}
            </p>
            <div className="table-wrap">
              <table className="data" data-testid="safe-browser-table">
                <thead><tr><th>Page</th><th>Console errors</th><th>Script crashes</th><th>Failed files</th><th>Broken images</th><th>Text shown</th></tr></thead>
                <tbody>
                  {b.pages.map((p) => (
                    <tr key={p.url}>
                      <td><span className="mono">{p.url}</span>{p.error ? <div className="muted small">Not opened: {p.error}</div> : null}</td>
                      <td>{p.ok ? p.console_errors : '—'}</td><td>{p.ok ? p.script_errors : '—'}</td><td>{p.ok ? p.failed_files : '—'}</td><td>{p.ok ? p.broken_images : '—'}</td><td>{p.ok ? `${p.text_chars} chars` : '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {b.js_links.length > 0 && (
              <details>
                <summary className="small">Addresses found only after JavaScript ({b.js_links_total})</summary>
                <ul className="small" style={{ margin: 0, paddingLeft: 18 }}>{b.js_links.slice(0, 30).map((u) => <li key={u}><span className="mono">{u}</span></li>)}</ul>
              </details>
            )}
            <button type="button" className="btn" onClick={onRun} disabled={busy} data-testid="safe-browser-rerun">Run again</button>
          </div>
        )}
      </Card>
    </div>
  )
}

function DesignCard({ design, busy, error, onRun }: { design: DesignReview | undefined; busy: boolean; error: string | null; onRun: () => void }) {
  return (
    <div id="safe-anchor-design">
      <Card title={`Design & usability (HCI, UI, UX)${design?.status === 'completed' ? ` (${design.findings.length})` : ''}`} testId="safe-design">
        <p className="muted small" style={{ marginTop: 0 }}>
          The page is opened in a real browser at desktop, tablet and phone width and measured: contrast, text size, tap targets, overflow, overlaps, keyboard focus, labels and heading structure. Nothing is clicked, typed or submitted. This is a rule-based review, not a usability test with people.
        </p>
        {busy && <p data-testid="safe-design-running" className="muted">Opening the page at three screen sizes. This usually takes 30 to 90 seconds…</p>}
        {error && <div className="alert bad" role="alert" data-testid="safe-design-error">{error}</div>}
        {!design && !busy && (
          <button type="button" className="btn" onClick={onRun} data-testid="safe-design-run">Run design review</button>
        )}
        {design && design.status !== 'completed' && (
          <div className="alert warn" data-testid="safe-design-failed">The design review could not run: {design.error ?? design.status}.</div>
        )}
        {design?.status === 'completed' && (
          <div className="stack">
            <p className="small muted" style={{ margin: 0 }} data-testid="safe-design-meta">
              {design.pages.length} page{design.pages.length === 1 ? '' : 's'} measured at {Object.keys(design.pages[0]?.viewports ?? {}).join(', ')} in {design.seconds?.toFixed(0)} s · {design.requests_made} page requests (read only){design.blocked_requests ? ` · ${design.blocked_requests} blocked` : ''}.
            </p>
            {design.findings.length > 0 && !design.shots && (
              <p className="small muted" style={{ margin: 0 }} data-testid="safe-design-noshots">Pictures of the problems are not kept. Run the scan again to see them.</p>
            )}
            {design.findings.length === 0 && <p className="muted">No defects were measured and no observations were raised by these checks.</p>}
            {(Object.keys(CLASS_LABEL) as DesignFinding['class'][]).map((k) => {
              const rows = design.findings.filter((f) => f.class === k)
              if (rows.length === 0) return null
              return <DesignGroup key={k} k={k} rows={rows} all={design.findings} shots={design.shots} />
            })}
            <details>
              <summary className="small">What this review does not cover</summary>
              <ul className="small muted" style={{ margin: 0, paddingLeft: 18 }}>
                {design.limitations.map((l) => <li key={l}>{l}</li>)}
              </ul>
            </details>
          </div>
        )}
      </Card>
    </div>
  )
}

const VERIFY_LABEL: Record<string, string> = { confirmed: 'Confirmed', suspected: 'Suspected', needs_review: 'Needs review' }
const VERIFY_TONE: Record<string, Tone> = { confirmed: 'ok', suspected: 'warn', needs_review: 'neutral' }

function VerifyBadge({ f }: { f: SafeFinding }) {
  if (!f.verification) return null
  return <Badge tone={VERIFY_TONE[f.verification.status] ?? 'neutral'} testId={`safe-verify-${f.id}`} title={`${f.verification.method}: ${f.verification.detail}`}>{VERIFY_LABEL[f.verification.status] ?? f.verification.status}</Badge>
}

function VerificationCard({ r, busy, error, onRun }: { r: SafeScanReport; busy: boolean; error: string | null; onRun: () => void }) {
  const v = r.verification
  return (
    <div id="safe-anchor-verification">
      <Card title="Verification results" testId="safe-verification">
        <p className="muted small" style={{ marginTop: 0 }}>
          After the scan, the affected places are read a second time. <strong>Confirmed</strong>: the same problem was there again. <strong>Suspected</strong>: it was not there this time, so it may be temporary or a mistake. <strong>Needs review</strong>: a second reading is not possible for this kind of finding (wording, site-wide measurements, overall signals).
        </p>
        {busy && <p className="muted" data-testid="safe-verify-running">Reading the affected places again…</p>}
        {error && <div className="alert bad" role="alert" data-testid="safe-verify-error">{error}</div>}
        {!v && !busy && <button type="button" className="btn" onClick={onRun} data-testid="safe-verify-run">Verify findings</button>}
        {v && (
          <div className="stack">
            <p data-testid="safe-verify-summary" style={{ margin: 0 }}>
              <strong>{v.counts.confirmed}</strong> confirmed · <strong>{v.counts.suspected}</strong> suspected · <strong>{v.counts.needs_review}</strong> need review (of {v.total}). {v.pages_read_again} page(s) read again{v.browser_pages_reopened ? `, ${v.browser_pages_reopened} reopened in the browser` : ''} in {v.seconds.toFixed(0)} s.
            </p>
            <p className="small muted" style={{ margin: 0 }}>{v.limit}</p>
            {r.findings.some((f) => f.verification?.status === 'suspected') && (
              <ul className="small" style={{ margin: 0, paddingLeft: 18 }} data-testid="safe-verify-suspected">
                {r.findings.filter((f) => f.verification?.status === 'suspected').map((f) => <li key={f.id}><strong>{f.title}</strong>: {f.verification?.detail}</li>)}
              </ul>
            )}
            <button type="button" className="btn" onClick={onRun} disabled={busy} data-testid="safe-verify-rerun">Verify again</button>
          </div>
        )}
      </Card>
    </div>
  )
}

function FindingRow({ f, index, report }: { f: SafeFinding; index: number; report: SafeScanReport }) {
  return (
    <li className="stack finding-item" data-sev={f.severity} style={{ gap: 4 }} data-testid={`safe-finding-${f.id}`}>
      <div className="row">
        <SeverityBadge severity={f.severity} />
        <strong>{f.title}</strong>
        <VerifyBadge f={f} />
      </div>
      {f.detail && <p className="muted small" style={{ margin: 0 }}>{f.detail}</p>}
      <LocationList f={f} index={index} report={report} />
      <EvidenceView evidence={f.evidence} />
      <AiAnalysis a={f.ai} />
    </li>
  )
}


const AGENT_TONE: Record<SafeAgent['status'], Tone> = { completed: 'ok', skipped: 'neutral', pending: 'info', failed: 'bad' }

function AgentsCard({ agents }: { agents: SafeAgent[] }) {
  return (
    <Card title="What each agent did" testId="safe-agents">
      <p className="muted small" style={{ marginTop: 0 }}>
        Each agent is a separate analyser with its own checks, run on the real pages that were fetched. They are rule-based programs. No AI model writes or changes these findings. The AI agent crew further down reads them and writes the explanations, always labelled as AI.
      </p>
      <ul className="stack agentlist" style={{ listStyle: 'none', margin: 0, padding: 0 }}>
        {agents.map((a) => (
          <li key={a.id} data-status={a.status} data-testid={`safe-agent-${a.id}`}>
            <div className="row">
              <strong>{a.name}</strong>
              <Badge tone={AGENT_TONE[a.status]}>{a.status}</Badge>
              <span className="muted small">{a.findings} finding{a.findings === 1 ? '' : 's'}{a.detail ? ` · ${a.detail}` : ''}</span>
            </div>
            <p className="muted small" style={{ margin: '2px 0' }}>{a.does}</p>
            {a.checks.length > 0 && (
              <details>
                <summary className="small">Checks performed ({a.checks.length})</summary>
                <ul className="small" style={{ margin: 0, paddingLeft: 18 }}>{a.checks.map((c) => <li key={c}>{c}</li>)}</ul>
              </details>
            )}
          </li>
        ))}
      </ul>
    </Card>
  )
}

function CoverageCard({ c, jsLinks = 0 }: { c: NonNullable<SafeScanReport['crawl']>['coverage']; jsLinks?: number }) {
  if (!c) return null
  const complete = c.complete && jsLinks === 0
  const items: [string, number, string][] = [
    ['Addresses found', c.discovered, 'discovered'],
    ['Read', c.crawled, 'crawled'],
    ['Waiting (not read)', c.pending, 'pending'],
    ['Failed', c.failed, 'failed'],
    ['Skipped', c.skipped, 'skipped'],
    ['Duplicate', c.duplicate, 'duplicate'],
    ['Need JavaScript', c.js_required, 'js'],
    ['Login / access blocked', c.auth_blocked, 'auth'],
  ]
  return (
    <div data-testid="safe-coverage" style={{ marginBottom: 12 }}>
      <p style={{ margin: '0 0 6px' }}>
        <strong data-testid="safe-coverage-percent">{c.percent}% of the addresses found were read</strong>{' '}
        <Badge tone={complete ? 'ok' : 'warn'}>{complete ? 'Complete' : 'Partial scan'}</Badge>
      </p>
      <div className="progress"><span style={{ width: `${Math.min(100, c.percent)}%` }} /></div>
      {jsLinks > 0 ? <p className="small muted" data-testid="safe-coverage-js">Not complete: {jsLinks} more same-site address(es) appear only after JavaScript runs and were not crawled.</p> : null}
      {!c.complete && c.why_not_complete ? <p className="small muted" data-testid="safe-coverage-why">Not complete: {c.why_not_complete}.</p> : null}
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginTop: 8 }}>
        {items.map(([label, n, key]) => (
          <div key={key} data-testid={`safe-coverage-${key}`} style={{ minWidth: 120 }}>
            <div className="small muted">{label}</div>
            <strong>{n}</strong>
          </div>
        ))}
      </div>
      {c.js_required > 0 ? <p className="small muted">“Need JavaScript” pages carry almost no text in their HTML; what they show is built in the browser, so only part of them could be checked.</p> : null}
    </div>
  )
}

const VS_TONE: Record<VisitorSafety['verdict'], Tone> = { ok: 'ok', concern: 'warn', attention: 'bad' }
const VS_TEXT: Record<VisitorSafety['verdict'], string> = { ok: 'No warning signs found', concern: 'Some points to be aware of', attention: 'Be careful: a serious problem was found' }
const VS_Q_LABEL: Record<string, string> = { ok: 'No problem found', concern: 'Be aware', attention: 'Serious' }

function VisitorSafetyCard({ v }: { v: VisitorSafety }) {
  return (
    <Card title="Is my data safe on this site?" testId="safe-visitor">
      <p className={`vs-verdict ${v.verdict}`} style={{ marginTop: 0 }}>
        <Badge tone={VS_TONE[v.verdict]} testId="safe-visitor-verdict">{VS_TEXT[v.verdict]}</Badge>{' '}
        {v.asks_for.length > 0 ? <span data-testid="safe-visitor-asks">This site asks visitors for: <strong>{v.asks_for.join(', ')}</strong>.</span> : <span className="muted small" data-testid="safe-visitor-asks">No form asking for personal data was found on the pages read.</span>}
      </p>
      <div className="vs-grid">
        {v.questions.map((q) => (
          <div key={q.id} className={`vs-q ${q.status}`} data-testid={`safe-visitor-${q.id}`}>
            <div className="row" style={{ gap: 8 }}><Badge tone={VS_TONE[q.status]}>{VS_Q_LABEL[q.status]}</Badge><strong>{q.question}</strong></div>
            <div className="small muted">{q.summary}</div>
            {q.items.length > 0 && (
              <ul className="small" style={{ margin: '4px 0 0', paddingLeft: 18 }}>
                {q.items.map((i) => <li key={i.finding_id}><SeverityBadge severity={i.severity as never} /> {i.title} <span className="muted">({i.source})</span></li>)}
              </ul>
            )}
          </div>
        ))}
      </div>
      <p className="small muted" data-testid="safe-visitor-a3" style={{ marginBottom: 0 }}>
        {v.a3.ran ? 'The passive security agent (A3) took part.' : `The passive security agent (A3) did not run${v.a3.detail ? `: ${v.a3.detail}` : ''}.`} {v.note}
      </p>
    </Card>
  )
}

function PageIssuesButton({ r, url }: { r: SafeScanReport; url: string }) {
  const open = useViewer()
  const n = r.findings.filter((f) => (f.locations ?? []).some((l) => l.page === url)).length
  return <button type="button" className="linklike small" onClick={() => open?.({ page: url })} data-testid={`safe-page-issues-${url}`}>{n} issue{n === 1 ? '' : 's'} · view</button>
}

function CrawlCard({ r }: { r: SafeScanReport }) {
  const c = r.crawl
  const rows = r.pages ?? []
  if (!c) return null
  return (
    <Card title={`Pages checked (${c.pages_crawled})`} testId="safe-crawl">
      <CoverageCard c={c.coverage} jsLinks={r.browser?.js_links_total ?? 0} />
      <p className="small" data-testid="safe-crawl-summary" style={{ marginTop: 0 }}>
        {c.pages_crawled} page{c.pages_crawled === 1 ? '' : 's'} read of at most {c.requested_pages}
        {c.stopped_by ? ` (stopped: ${c.stopped_by})` : ''}. {c.links_checked} internal link{c.links_checked === 1 ? '' : 's'} tested. {c.robots.found ? 'robots.txt was found and obeyed.' : 'No robots.txt.'}
        {c.sitemap_urls ? ` ${c.sitemap_urls} address(es) came from the sitemap.` : ''} {c.external_links ? `${c.external_links_seen} link(s) to other sites were found; ${c.external_links.checked} were tested once each (${c.external_links.broken} broken, ${c.external_links.unverified} could not be verified because the other site refuses automated visitors).` : `${c.external_links_seen} link(s) to other sites were counted but not opened.`} {c.queue_left > 0 ? `${c.queue_left} more page(s) were found and not read.` : ''}
      </p>
      <div className="table-wrap">
        <table className="data" data-testid="safe-pages-table">
          <thead>
            <tr><th>Page</th><th>Status</th><th>Words</th><th>Reading ease</th><th>Response</th><th>Issues</th></tr>
          </thead>
          <tbody>
            {rows.map((p) => (
              <tr key={p.url}>
                <td><span className="mono">{p.url}</span>{p.title ? <div className="muted small">{p.title}</div> : null}</td>
                <td>{p.status ?? '—'}</td>
                <td>{p.words ?? '—'}</td>
                <td>{p.reading_ease ?? '—'}</td>
                <td>{p.total_ms ? `${Math.round(p.total_ms)} ms` : '—'}</td>
                <td>{p.ok && (p.status ?? 0) < 400 ? <PageIssuesButton r={r} url={p.url} /> : '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {c.skipped.length > 0 && (
        <details>
          <summary className="small">Skipped ({c.skipped.length})</summary>
          <ul className="small" style={{ margin: 0, paddingLeft: 18 }}>{c.skipped.map((x) => <li key={x.url}><span className="mono">{x.url}</span>: {x.reason}</li>)}</ul>
        </details>
      )}
    </Card>
  )
}

export function SafeScanResult({ scan, crewState = null, crewBusy = false, crewError = null, onCrew = () => undefined, onCrewStop = () => undefined, browserBusy = false, browserError = null, onBrowser = () => undefined, verifyBusy = false, verifyError = null, onVerify = () => undefined, designBusy = false, evidenceBusy = false, evidenceError = null, designError = null, onDesign = () => undefined }: { scan: SafeScan; crewState?: CrewState | null; crewBusy?: boolean; crewError?: string | null; onCrew?: () => void; onCrewStop?: () => void; browserBusy?: boolean; browserError?: string | null; onBrowser?: () => void; verifyBusy?: boolean; verifyError?: string | null; onVerify?: () => void; designBusy?: boolean; evidenceBusy?: boolean; evidenceError?: string | null; designError?: string | null; onDesign?: () => void }) {
  const working = designBusy || evidenceBusy || browserBusy || verifyBusy
  const r = scan.report
  const [pdfBusy, setPdfBusy] = useState(false)
  const [pdfErr, setPdfErr] = useState<string | null>(null)
  const onPdf = async () => {
    setPdfBusy(true)
    setPdfErr(null)
    try {
      await downloadReportPdf(scan, api.safeScanReportPdf)
    } catch (e) {
      setPdfErr(`The PDF could not be made (${errorMessage(e)}). You can still save the web page file and print it to PDF.`)
    } finally {
      setPdfBusy(false)
    }
  }
  const lv = LEVEL[r.summary.level]
  const m = r.measurements as Record<string, number | boolean | string | null>
  const site = (r.measurements as Record<string, unknown>).site as { pages: number; avg_ttfb_ms: number | null } | undefined
  const [viewer, setViewer] = useState<ViewerTarget | null>(null)
  return (
    <ViewerContext.Provider value={setViewer}>
    <div className="stack" data-testid="safe-result">
      {r.visitor_safety && <VisitorSafetyCard v={r.visitor_safety} />}
      <div className="scorecard" data-testid="safe-scorecard" aria-label="Summary by area">
        {(['trust', 'security', 'privacy', 'performance', 'accessibility', 'content', 'usability'] as SafeFindingCategory[]).map((k) => (
          <Score key={k} id={k} items={r.findings.filter((f) => f.category === k)} />
        ))}
        <Score id="design" items={r.design?.status === 'completed' ? r.design.findings.filter((f) => f.class !== 'uncertain') : null} pending={designBusy ? 'measuring…' : r.design ? 'did not run' : 'not run yet'} />
      </div>
      <Card title="Result" className="result-card">
        <div className="row" style={{ marginBottom: 8 }}>
          <Badge tone={lv.tone} testId="safe-level">{lv.label}</Badge>
          <span className="muted small">checked {fmtDate(r.checked_at)} in {(r.duration_ms / 1000).toFixed(1)} s</span>
          <span className="row" style={{ marginLeft: 'auto', gap: 6 }}>
            <button type="button" className="btn small primary" onClick={onPdf} disabled={pdfBusy} title={working ? 'Some steps are still running; the PDF will contain what is finished so far' : 'Save a PDF report on your computer. Nothing is stored by Auto Detect & Fix.'} data-testid="safe-download-pdf">
              {pdfBusy ? 'Preparing PDF…' : 'Download PDF'}
            </button>
            <button type="button" className="btn small" onClick={() => downloadReport(scan)} title="Save the same report as a web page file" data-testid="safe-download">
              Download web page
            </button>
          </span>
        </div>
        <p className="small muted" style={{ margin: '0 0 8px' }}>{working ? 'Some steps are still running (' + [browserBusy && 'rendered page check', verifyBusy && 'verification', designBusy && 'design review', evidenceBusy && 'pictures of security problems'].filter(Boolean).join(', ') + '). You can download now: the report contains everything that has finished; download again later to include the rest. ' : 'The report is made when you click and saved on your computer. Auto Detect & Fix keeps no copy.'}</p>
        {evidenceError && <p className="small" role="alert" style={{ color: 'var(--bad, #b91c1c)' }} data-testid="safe-evidence-error">The pictures of security problems could not be made ({evidenceError}). The written places are still shown.</p>}
        {pdfErr && <p className="small" role="alert" style={{ color: 'var(--bad, #b91c1c)' }} data-testid="safe-pdf-error">{pdfErr}</p>}
        <p data-testid="safe-summary-text">{r.summary.text}</p>
        <p className="muted small" style={{ margin: 0 }}>
          {r.url}
          {r.final_url && r.final_url !== r.url ? ` → ${r.final_url}` : ''}
          {r.page.title ? ` · “${r.page.title}”` : ''}
        </p>
        {r.status === 'unreachable' && (
          <div className="alert warn" role="alert" data-testid="safe-unreachable" style={{ marginTop: 12 }}>
            The page could not be read: {r.error}. The checks that do not need the page (domain age, reputation) were still run.
          </div>
        )}
        <details style={{ marginTop: 12 }}>
          <summary className="small">How this level is decided</summary>
          <p className="small muted">{r.summary.rule}</p>
        </details>
      </Card>

      <FixFirstCard r={r} />
      <TechCard r={r} />
      <HeatmapCard r={r} renderFinding={(f, i) => <FindingRow f={f} index={i} report={r} />} renderDesign={(d, i) => <DesignRow f={d} i={i} />} />
      {r.pipeline && r.pipeline.length > 0 && <PipelineCard stages={r.pipeline} deep={r.deep} />}
      {r.fixes && <LiveFixesCard fx={r.fixes} />}
      {r.repairs && <RepairsCard r={r.repairs} />}
      {r.agents && r.agents.length > 0 && <AgentsCard agents={r.agents} />}
      <CrawlCard r={r} />

      <Card title="Connection and domain" testId="safe-facts">
        <ul className="small" style={{ margin: 0, paddingLeft: 18 }}>
          <li data-testid="safe-tls">
            {r.tls
              ? r.tls.verified
                ? `TLS certificate verified (${r.tls.protocol ?? 'TLS'}, issuer ${r.tls.issuer ?? 'unknown'}, ${r.tls.days_left} days left)`
                : `TLS certificate NOT verified: ${r.tls.verify_error ?? 'unknown reason'}`
              : r.final_url?.startsWith('http://')
                ? 'No TLS: the page is served over plain http'
                : 'TLS was not examined'}
          </li>
          <li data-testid="safe-domain">
            {r.domain.checked && typeof r.domain.age_days === 'number'
              ? `Domain registered ${fmtDate(r.domain.registered)} (${r.domain.age_days} days ago)`
              : `Domain age not checked: ${r.domain.reason ?? 'no data'}`}
          </li>
          <li data-testid="safe-reputation">
            {r.reputation.checked ? (r.reputation.listed ? `Listed by Google Safe Browsing: ${(r.reputation.threats ?? []).join(', ')}` : 'Not listed by Google Safe Browsing') : `Reputation list not checked: ${r.reputation.reason ?? ''}`}
          </li>
          {r.page.redirects.length > 1 && <li>{r.page.redirects.length - 1} redirect(s) followed</li>}
        </ul>
      </Card>

      {SECTIONS.map((s) => {
        const items = r.findings.filter((f) => f.category === s.key)
        return (
          <div key={s.key} id={`safe-anchor-${s.key}`}>
          <Card title={`${s.title} (${items.length})`} testId={`safe-section-${s.key}`}>
            <p className="muted small" style={{ marginTop: 0 }}>{s.hint}</p>
            <SeverityBar items={items} />
            {items.length === 0 ? <p className="muted">Nothing found by these checks.</p> : <ul className="stack" style={{ listStyle: 'none', margin: 0, padding: 0 }}>{items.map((f) => <FindingRow key={f.id} f={f} index={r.findings.indexOf(f)} report={r} />)}</ul>}
            {s.key === 'performance' && typeof m.ttfb_ms === 'number' && (
              <p className="small muted" data-testid="safe-measurements" style={{ marginBottom: 0 }}>
                {site && site.avg_ttfb_ms ? `Across ${site.pages} pages: average first byte ${Math.round(site.avg_ttfb_ms)} ms. Entered page: ` : ''}First byte {Math.round(m.ttfb_ms)} ms · total {Math.round(Number(m.total_ms))} ms · HTML {Math.round(Number(m.html_bytes) / 1024)} KB ({m.compressed ? 'compressed' : 'uncompressed'}) · {String(m.redirects)} redirect(s)
              </p>
            )}
            {s.key === 'performance' && r.pages && <DelayChart pages={r.pages} />}
          </Card>
          </div>
        )
      })}

      <VerificationCard r={r} busy={verifyBusy} error={verifyError} onRun={onVerify} />

      <AgentCrewCard state={crewState} stored={r.crew} busy={crewBusy} error={crewError} onRun={onCrew} onStop={onCrewStop} report={r} />

      <BrowserCard r={r} busy={browserBusy} error={browserError} onRun={onBrowser} />

      <DesignCard design={r.design} busy={designBusy} error={designError} onRun={onDesign} />

      <Card title="What this scan did not check" testId="safe-not-checked">
        <ul className="small" style={{ margin: 0, paddingLeft: 18 }}>
          {r.not_checked.map((n) => (
            <li key={n.check}>
              <strong>{n.check}</strong>
              {n.reason ? `: ${n.reason}` : ''}
            </li>
          ))}
        </ul>
        <h3 style={{ fontSize: 14 }}>Limitations</h3>
        <ul className="small muted" style={{ margin: 0, paddingLeft: 18 }}>
          {r.limitations.map((l) => (
            <li key={l}>{l}</li>
          ))}
        </ul>
        {r.third_parties.length > 0 && <p className="small muted">Sent to third parties for this scan: {r.third_parties.join('; ')}.</p>}
      </Card>
      {viewer && <IssueViewer scanId={scan.id} target={viewer} report={r} onClose={() => setViewer(null)} />}
    </div>
    </ViewerContext.Provider>
  )
}

const STAGE_TONE: Record<PipelineStage['status'], Tone> = { completed: 'ok', skipped: 'neutral', pending: 'info', failed: 'bad', running: 'warn' }
const AGENT_NAME: Record<string, string> = { a1_functional: 'A1 Functional', a2_hci: 'A2 HCI & UX', a3_security: 'A3 Security', a4_performance: 'A4 Performance', a5_validation: 'A5 Validation (AIBV)' }

function StageList({ stages }: { stages: PipelineStage[] }) {
  return (
    <ul className="stack stages" style={{ listStyle: 'none', margin: 0, padding: 0 }} data-testid="safe-stages">
      {stages.map((s) => (
        <li key={s.id} data-status={s.status} data-testid={`safe-stage-${s.id}`}>
          <div className="row">
            <strong>{s.name}</strong>
            <Badge tone={STAGE_TONE[s.status]}>{s.status}</Badge>
            {s.seconds != null && <span className="muted small">{s.seconds.toFixed(0)} s</span>}
          </div>
          <p className="muted small" style={{ margin: '2px 0' }}>{s.detail ?? s.does}</p>
        </li>
      ))}
    </ul>
  )
}

function PipelineCard({ stages, deep }: { stages: PipelineStage[]; deep?: DeepSection }) {
  return (
    <Card title="What ran in this scan" testId="safe-pipeline">
      <p className="muted small" style={{ marginTop: 0 }}>Every stage is listed with what happened. A stage that could not run says why; nothing is simulated.</p>
      <StageList stages={stages} />
      {deep && (
        <div data-testid="safe-deep" style={{ marginTop: 12 }}>
          <h3 style={{ fontSize: 15, margin: '0 0 6px' }}>Active agents (orchestrator run, {deep.status}, {deep.findings} finding{deep.findings === 1 ? '' : 's'})</h3>
          <ul className="stack" style={{ listStyle: 'none', margin: 0, padding: 0 }}>
            {deep.agents.map((a) => (
              <li key={a.agent_id} className="row" data-testid={`safe-deep-${a.agent_id}`}>
                <strong>{AGENT_NAME[a.agent_id] ?? a.agent_id}</strong>
                <Badge tone={a.state === 'completed' ? 'ok' : a.state === 'failed' ? 'bad' : 'neutral'}>{a.state}</Badge>
                <span className="muted small">{a.findings_count != null ? `${a.findings_count} finding(s)` : ''}{a.detail ? ` · ${a.detail}` : ''}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </Card>
  )
}

const A7_TEXT: Record<string, { label: string; tone: Tone }> = {
  still_reproducible: { label: 'A7: still reproducible on the live site', tone: 'bad' },
  not_reproduced: { label: 'A7: not reproduced now', tone: 'ok' },
  not_retestable: { label: 'A7: not re-tested in this scan', tone: 'neutral' },
  error: { label: 'A7: re-test failed', tone: 'warn' },
}

function LiveFixesCard({ fx }: { fx: LiveFixes }) {
  return (
    <Card title={`Fix proposals (A6) and live re-tests (A7) (${fx.items.length})`} testId="safe-fixes">
      <p className="muted small" style={{ marginTop: 0 }}>{fx.note}</p>
      <ul className="stack" style={{ listStyle: 'none', margin: 0, padding: 0 }}>
        {fx.items.map((i) => (
          <li key={i.finding_id} className="stack" style={{ gap: 4 }} data-testid={`safe-fix-${i.finding_id}`}>
            <div className="row">
              <SeverityBadge severity={i.severity as 'low'} />
              <strong>{i.title}</strong>
              <Badge tone={A7_TEXT[i.a7.outcome]?.tone ?? 'neutral'}>{A7_TEXT[i.a7.outcome]?.label ?? i.a7.outcome}</Badge>
            </div>
            <p className="muted small" style={{ margin: 0 }}>{i.a7.detail}{i.a7.method ? ` (${i.a7.method})` : ''}</p>
            <p className="small" style={{ margin: 0 }}><strong>A6 ({i.a6.source === 'llm' ? 'AI model' : 'rule-based advice'}):</strong> {i.a6.summary}</p>
            <ul className="small" style={{ margin: 0, paddingLeft: 18 }}>{i.a6.fixes.map((x) => <li key={x.title}><strong>{x.title}</strong> ({x.likelihood}): {x.detail}</li>)}</ul>
          </li>
        ))}
      </ul>
      {fx.not_covered > 0 && <p className="muted small" style={{ marginBottom: 0 }}>{fx.not_covered} more finding(s) were not worked on (limit per scan).</p>}
    </Card>
  )
}

function RepairsCard({ r }: { r: NonNullable<SafeScanReport['repairs']> }) {
  const [state, setState] = useState<Record<string, string>>({})
  const [err, setErr] = useState<string | null>(null)
  const decide = async (x: RepairOutcome, approve: boolean) => {
    setErr(null)
    try {
      await api.approveRepair(x.repair_id, approve)
      setState((s) => ({ ...s, [x.repair_id]: approve ? 'approved' : 'rejected' }))
    } catch (e) {
      setErr(errorMessage(e))
    }
  }
  return (
    <Card title={`Repairs by A6 and checks by A7 (${r.results.length})`} testId="safe-repairs">
      <p className="muted small" style={{ marginTop: 0 }}>{r.note} A7 re-tests each patch independently: your build, your tests and a re-run of the original failure.</p>
      {err && <div className="alert bad" role="alert">{err}</div>}
      <ul className="stack" style={{ listStyle: 'none', margin: 0, padding: 0 }}>
        {r.results.map((x) => (
          <li key={x.repair_id} className="stack" style={{ gap: 4 }} data-testid={`safe-repair-${x.repair_id}`}>
            <div className="row">
              <strong>{x.title}</strong>
              <Badge tone={x.status === 'awaiting_approval' ? 'ok' : x.status === 'failed' ? 'bad' : 'warn'}>{state[x.repair_id] ?? x.status}</Badge>
              {x.verification && <Badge tone={x.verification.fixed ? 'ok' : 'warn'}>A7: {x.verification.verdict ?? 'no verdict'}</Badge>}
            </div>
            {x.reason && <p className="muted small" style={{ margin: 0 }}>{x.reason}</p>}
            {x.explanation && <p className="small" style={{ margin: 0 }}>{x.explanation}</p>}
            {x.verification?.notes && <p className="muted small" style={{ margin: 0 }}>A7: {x.verification.notes}</p>}
            {x.changed_files.length > 0 && <p className="small mono" style={{ margin: 0 }}>{x.changed_files.join(', ')}</p>}
            {x.diff && <DiffView diff={x.diff} testId={`safe-repair-diff-${x.repair_id}`} />}
            {x.needs_approval && !state[x.repair_id] && (
              <div className="row">
                <button type="button" className="btn small primary" onClick={() => void decide(x, true)} data-testid={`safe-repair-approve-${x.repair_id}`}>Approve (records your decision, merges nothing)</button>
                <button type="button" className="btn small" onClick={() => void decide(x, false)} data-testid={`safe-repair-reject-${x.repair_id}`}>Reject</button>
              </div>
            )}
          </li>
        ))}
      </ul>
      {r.skipped.length > 0 && (
        <details style={{ marginTop: 8 }}>
          <summary className="small">Not repaired ({r.skipped.length})</summary>
          <ul className="small" style={{ margin: 0, paddingLeft: 18 }}>{r.skipped.map((s) => <li key={s.finding}><strong>{s.finding}</strong>: {s.reason}</li>)}</ul>
        </details>
      )}
    </Card>
  )
}

const POLL_MS = import.meta.env.MODE === 'test' ? 5 : 1500
// A scan keeps running on the server while the page cannot reach it; the page waits this many polls (about 2 minutes) before giving up.
const MAX_LOST_POLLS = import.meta.env.MODE === 'test' ? 6 : 80
const PHASE_TEXT: Record<string, string> = { starting: 'Reading the first page', crawling: 'Reading the pages of the site', checking: 'Checking scripts and links', analysing: 'Analysing every page', browser: 'Opening pages in a real browser', verify: 'Verifying every finding', orchestrator: 'Agents are testing the site', repair: 'A6 is repairing, A7 is re-testing', design: 'Design and usability review', crew: 'AI crew is writing the analysis', done: 'Finishing' }

function LiveCoverageBoard({ c }: { c: LiveCoverage }) {
  const pct = c.discovered > 0 ? Math.min(100, Math.round((c.crawled / c.discovered) * 100)) : 0
  const items: [string, number, string][] = [
    ['Found', c.discovered, 'discovered'],
    ['Read', c.crawled, 'crawled'],
    ['Waiting', c.pending, 'pending'],
    ['Reading now', c.processing, 'processing'],
    ['Failed', c.failed, 'failed'],
    ['Skipped', c.skipped, 'skipped'],
  ]
  const reasons = Object.entries(c.skip_reasons ?? {})
  return (
    <div data-testid="live-coverage" style={{ display: 'flex', flexWrap: 'wrap', gap: 12, alignItems: 'flex-end' }}>
      {items.map(([label, n, key]) => (
        <div key={key} data-testid={`live-coverage-${key}`} style={{ minWidth: 80 }}>
          <div className="small muted">{label}</div>
          <strong>{n}</strong>
        </div>
      ))}
      <div className="small muted" data-testid="live-coverage-percent">{pct}% of the addresses found are read</div>
      {reasons.length > 0 && <div className="small muted" data-testid="live-coverage-reasons">Skipped because: {reasons.map(([k, v]) => `${k} (${v})`).join(', ')}</div>}
    </div>
  )
}

const RETEST_LABEL: Record<RetestItem['status'], string> = { pending: 'Pending', running: 'Running', completed: 'Completed', failed: 'Failed' }

function RetestBoard({ items }: { items: RetestItem[] }) {
  return (
    <div data-testid="retest-queue" className="small">
      <strong>A7 re-tests</strong>
      <ul style={{ margin: '4px 0 0', paddingLeft: 18 }}>
        {items.map((i) => (
          <li key={i.finding_id} data-testid={`retest-${i.status}`}>
            <Badge tone={i.status === 'completed' ? 'ok' : i.status === 'failed' ? 'bad' : 'warn'}>{RETEST_LABEL[i.status]}</Badge> {i.title}
            {i.kind === 'browser' ? ' (real browser)' : ''}{i.attempts > 1 ? ` · try ${i.attempts}` : ''}{i.detail && i.status !== 'pending' ? <span className="muted"> — {i.detail}</span> : null}
          </li>
        ))}
      </ul>
    </div>
  )
}

function JobProgress({ job, onStop }: { job: SafeJob; onStop: () => void }) {
  const pct = job.pages_found > 0 ? Math.min(100, Math.round((job.pages_done / job.pages_found) * 100)) : 4
  return (
    <div className="stack" data-testid="safe-progress" style={{ gap: 6, textAlign: 'left' }}>
      <div className="row"><strong>{PHASE_TEXT[job.phase] ?? 'Working'}</strong><span className="muted small">{Math.round(job.elapsed_seconds)} s</span><button type="button" className="btn small" style={{ marginLeft: 'auto' }} onClick={onStop} data-testid="safe-stop" title="Stops reading more pages and shows the report for the pages read so far (marked as a partial scan)">Stop and show results so far</button></div>
      <div className="progress" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}><span style={{ width: `${pct}%` }} /></div>
      {job.coverage && <LiveCoverageBoard c={job.coverage} />}
      {job.retests && job.retests.length > 0 && <RetestBoard items={job.retests} />}
      {job.stages && job.stages.length > 0 && <StageList stages={job.stages} />}
      <p className="small muted" style={{ margin: 0 }}>{job.pages_done} page{job.pages_done === 1 ? '' : 's'} read{job.pages_found > job.pages_done ? `, ${job.pages_found - job.pages_done} more found so far` : ''}.{job.current_url ? ` Last: ${shortPath(job.current_url)}` : ''}</p>
    </div>
  )
}

export function SafeScanPage() {
  const [url, setUrl] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [scan, setScan] = useState<SafeScan | null>(null)
  const history = useAsync(() => api.listSafeScans(), [])
  const [designBusy, setDesignBusy] = useState(false)
  const [designErr, setDesignErr] = useState<string | null>(null)
  const current = useRef<string | null>(null)

  const [job, setJob] = useState<SafeJob | null>(null)
  const [reconnecting, setReconnecting] = useState(false)
  const [notice, setNotice] = useState<string | null>(null)
  const [evBusy, setEvBusy] = useState(false)
  const [browserBusy, setBrowserBusy] = useState(false)
  const [verifyBusy, setVerifyBusy] = useState(false)
  const [verifyErr, setVerifyErr] = useState<string | null>(null)
  const [browserErr, setBrowserErr] = useState<string | null>(null)
  const [evErr, setEvErr] = useState<string | null>(null)
  const [crewState, setCrewState] = useState<CrewState | null>(null)
  const [crewBusy, setCrewBusy] = useState(false)
  const [crewErr, setCrewErr] = useState<string | null>(null)
  const crewStop = useRef(false)

  const design = async (id: string) => {
    setDesignBusy(true)
    setDesignErr(null)
    try {
      const res = await api.designReviewSafeScan(id)
      if (!res?.report) throw new Error('The design review returned no result.')
      if (current.current === id) setScan((prev) => ({ ...res, report: { ...res.report, evidence: prev?.report.evidence } }))
    } catch (e) {
      if (current.current === id) setDesignErr(errorMessage(e))
    } finally {
      if (current.current === id) setDesignBusy(false)
    }
  }

  const browserCheck = async (id: string) => {
    setBrowserBusy(true)
    setBrowserErr(null)
    try {
      const res = await api.browserCheckSafeScan(id)
      if (!res?.report) throw new Error('The rendered page check returned no result.')
      if (current.current === id) setScan((prev) => ({ ...res, report: { ...res.report, evidence: prev?.report.evidence, design: prev?.report.design ?? res.report.design } }))
    } catch (e) {
      if (current.current === id) setBrowserErr(errorMessage(e))
    } finally {
      if (current.current === id) setBrowserBusy(false)
    }
  }

  const verify = async (id: string) => {
    setVerifyBusy(true)
    setVerifyErr(null)
    try {
      const res = await api.verifySafeScan(id)
      if (!res?.report) throw new Error('The verification returned no result.')
      if (current.current === id) setScan((prev) => ({ ...res, report: { ...res.report, evidence: prev?.report.evidence, design: prev?.report.design ?? res.report.design } }))
    } catch (e) {
      if (current.current === id) setVerifyErr(errorMessage(e))
    } finally {
      if (current.current === id) setVerifyBusy(false)
    }
  }

  // The AI crew runs in the background on the server; this polls it and shows each step as it happens.
  const crew = async (id: string) => {
    setCrewBusy(true)
    setCrewErr(null)
    setCrewState(null)
    crewStop.current = false
    try {
      let st = await api.startCrewSafeScan(id)
      let trace = st.trace
      const merge = (s: CrewState) => ({ ...s, trace })
      if (current.current === id) setCrewState(merge(st))
      while (st.status === 'running') {
        await new Promise((r) => setTimeout(r, POLL_MS))
        if (current.current !== id) return
        st = await api.getCrewSafeScan(id, trace.length)
        trace = [...trace, ...st.trace]
        if (current.current === id) setCrewState(merge(st))
      }
      const done = st.scan
      if (done?.report && current.current === id) {
        setScan((prev) => ({ ...done, report: { ...done.report, evidence: prev?.report.evidence, design: prev?.report.design ?? done.report.design } }))
      }
    } catch (e) {
      if (current.current === id) setCrewErr(errorMessage(e))
    } finally {
      if (current.current === id) setCrewBusy(false)
    }
  }
  const crewStopNow = async (id: string) => {
    crewStop.current = true
    await api.cancelCrewSafeScan(id).catch(() => undefined)
  }

  const evidence = async (id: string) => {
    setEvBusy(true)
    setEvErr(null)
    try {
      const ev = await api.securityEvidenceSafeScan(id)
      if (current.current === id) setScan((prev) => (prev ? { ...prev, report: { ...prev.report, evidence: ev } } : prev))
    } catch (e) {
      if (current.current === id) setEvErr(errorMessage(e))
    } finally {
      if (current.current === id) setEvBusy(false)
    }
  }

  const run = async (resumeId?: string) => {
    setBusy(true)
    setErr(null)
    setNotice(null)
    setReconnecting(false)
    setScan(null)
    try {
      let j = resumeId ? await api.resumeCrawl(resumeId) : await api.startUnifiedScan(url.trim())
      setJob(j)
      let lost = 0
      let saved: string | null = null
      let recovered: SafeScan | null = null
      while (j.status === 'running') {
        await new Promise((r) => setTimeout(r, POLL_MS))
        try {
          j = await api.getSafeScanJob(j.id)
          lost = 0
          setReconnecting(false)
          if (j.scan_id) saved = j.scan_id
          setJob(j)
        } catch (e) {
          const http = e instanceof ApiError ? e.status : 0
          if (http === 404 && saved) {
            // the server restarted and forgot the running job; what it had already saved is still there
            recovered = await api.getSafeScan(saved)
            setNotice('The server restarted while this scan was running. This is what was saved before that; run the scan again for the full result.')
            break
          }
          if (http !== 0 && http < 500) throw e
          lost += 1
          setReconnecting(true)
          if (lost > MAX_LOST_POLLS) throw e
        }
      }
      setReconnecting(false)
      setJob(null)
      if (recovered) j = { ...j, status: 'done', scan: recovered }
      if (j.status !== 'done' || !j.scan) {
        setErr(j.status === 'cancelled' ? 'The scan was stopped.' : (j.error ?? 'The scan could not be completed.'))
        return
      }
      const created = j.scan
      current.current = created.id
      setDesignErr(null)
      setEvErr(null)
      setBrowserErr(null)
      setVerifyErr(null)
      setCrewErr(null)
      setCrewState(null)
      setScan(created)
      history.reload()
      setBusy(false)
      // The server already ran every stage (browser, verification, agents, design, AI crew). Only the pictures of security problems are made here.
      if (created.status === 'completed') await evidence(created.id)
    } catch (e) {
      setJob(null)
      setErr(errorMessage(e))
    } finally {
      setBusy(false)
    }
  }
  const stop = async () => {
    if (job) await api.cancelSafeScanJob(job.id).catch(() => undefined)
  }
  const open = async (id: string) => {
    setErr(null)
    try {
      const got = await api.getSafeScan(id)
      current.current = id
      setDesignBusy(false)
      setEvBusy(false)
      setDesignErr(null)
      setEvErr(null)
      setCrewBusy(false)
      setCrewErr(null)
      setCrewState(null)
      setScan(got)
    } catch (e) {
      setErr(errorMessage(e))
    }
  }
  const remove = async (id: string) => {
    setErr(null)
    try {
      await api.deleteSafeScan(id)
      if (scan?.id === id) setScan(null)
      history.reload()
    } catch (e) {
      setErr(errorMessage(e))
    }
  }

  return (
    <div className="stack">
      <section className="hero" data-testid="safe-hero">
        <h1>Scan</h1>
        <p>
          Paste a website address. In one run Auto Detect & Fix crawls the site, checks what visitor data it asks for and whether that is sent safely, looks for signs of a scam, opens pages in a real browser, verifies each finding, and the agents test function, design, validation and speed. A6 proposes fixes, A7 re-tests them, and the AI crew writes the analysis. One report at the end.
        </p>
        <form
          className="hero-form"
          onSubmit={(e) => {
            e.preventDefault()
            if (url.trim() && !busy) void run()
          }}
        >
          <input aria-label="Website address" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="example.com or https://example.com/page" inputMode="url" autoComplete="off" data-testid="safe-url" />
          <button type="submit" className="btn primary" disabled={busy || !url.trim()} data-testid="safe-submit">
            {busy ? 'Scanning…' : 'Scan website'}
          </button>
        </form>
        {busy && !job && <p className="hint" data-testid="safe-busy">Starting the scan…</p>}
        {reconnecting && <div className="alert warn" role="status" data-testid="safe-reconnecting">Lost contact with the server. Trying again… The scan keeps running there.</div>}
        {notice && <div className="alert warn" role="status" data-testid="safe-notice">{notice}</div>}
        {job && <JobProgress job={job} onStop={() => void stop()} />}
        {err && <div className="alert bad" role="alert" data-testid="safe-error">{err}</div>}
      </section>

      {scan && scan.report.crawl_job?.resumable && !busy && (
        <div className="card" data-testid="safe-partial" role="status">
          <strong>Partial scan:</strong> {scan.report.crawl?.pages_crawled ?? 0} page(s) were read; {scan.report.crawl?.queue_left ?? 0} more were found and not read ({scan.report.crawl?.stopped_by ?? 'stopped early'}). This is not a complete scan.{' '}
          <button type="button" className="btn small primary" data-testid="safe-continue" onClick={() => void run(scan.report.crawl_job?.id)}>Continue scanning</button>
          <span className="small muted"> Pages already read are not requested again.</span>
        </div>
      )}
      {scan && <SafeScanResult scan={scan} crewState={crewState} crewBusy={crewBusy} crewError={crewErr} onCrew={() => void crew(scan.id)} onCrewStop={() => void crewStopNow(scan.id)} browserBusy={browserBusy} browserError={browserErr} onBrowser={() => void browserCheck(scan.id)} verifyBusy={verifyBusy} verifyError={verifyErr} onVerify={() => void verify(scan.id)} designBusy={designBusy} evidenceBusy={evBusy} evidenceError={evErr} designError={designErr} onDesign={() => void design(scan.id)} />}

      <Card title="Recent scans" testId="safe-history">
        <Async state={history} lines={2}>
          {(rows) =>
            rows.length === 0 ? (
              <EmptyState title="No scans yet" testId="safe-history-empty">Scan a website above and it will appear here.</EmptyState>
            ) : (
              <ul style={{ listStyle: 'none', margin: 0, padding: 0 }} className="stack">
                {rows.map((r) => (
                  <li key={r.id} className="row" data-testid={`safe-row-${r.id}`}>
                    <button type="button" className="btn small" onClick={() => void open(r.id)} data-testid={`safe-open-${r.id}`}>{r.url}</button>
                    {r.level && <Badge tone={LEVEL[r.level].tone}>{LEVEL[r.level].label}</Badge>}
                    {r.status === 'unreachable' && <Badge tone="warn">unreachable</Badge>}
                    <span className="muted small">{fmtDate(r.created_at)}</span>
                    <button type="button" className="btn small" onClick={() => void remove(r.id)} aria-label={`Delete Safe Scan of ${r.url}`} data-testid={`safe-delete-${r.id}`}>Delete</button>
                  </li>
                ))}
              </ul>
            )
          }
        </Async>
      </Card>
    </div>
  )
}
