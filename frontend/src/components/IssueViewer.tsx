import { createContext, useContext, useEffect, useMemo, useRef, useState } from 'react'
import { api, errorMessage } from '../lib/api'
import { shortPath } from '../lib/plain'
import type { AiCodeSuggestion, PageView, PageViewMarker, SafeScanReport } from '../types/api'
import { AiAnalysis } from './AgentCrew'
import { Badge, SeverityBadge, type Tone } from './Badge'

export interface ViewerTarget { page: string; finding?: number; location?: number }
/** Lets any finding row open the viewer without passing a callback through every component. */
export const ViewerContext = createContext<((t: ViewerTarget) => void) | null>(null)
export const useViewer = () => useContext(ViewerContext)

const VERIFY_TONE: Record<string, Tone> = { confirmed: 'ok', suspected: 'warn', needs_review: 'neutral' }
const SEV_COLOR: Record<string, string> = { high: '#dc2626', critical: '#dc2626', medium: '#ea580c', low: '#ca8a04', info: '#2563eb' }

/** One finding that points at many elements (for example 84 links) is ONE issue with many boxes, not 84 issues. */
function groupMarkers(ms: PageViewMarker[]): PageViewMarker[] {
  const out: PageViewMarker[] = []
  const at = new Map<string, PageViewMarker>()
  for (const m of ms) {
    const key = `${m.source}|${m.id ?? ''}|${m.title}`
    const g = at.get(key)
    if (g) {
      g.members?.push(m)
      g.boxes = [...(g.boxes ?? []), ...(m.boxes ?? [])]
    } else {
      const first: PageViewMarker = { ...m, members: [m], boxes: [...(m.boxes ?? [])], n: out.length + 1 }
      at.set(key, first)
      out.push(first)
    }
  }
  return out
}

const CHECK_WORD: Record<string, string> = { verified: 'verified by the same rule', not_fixed: 'NOT fixed by this code', side_effect: 'fixes it but causes another finding', not_checkable: 'AI suggestion, not checked by a rule (apply, then scan again)' }

/** Code from the AI for a finding the written catalogue has no code for. Asked on demand (one model call), checked in code before it is shown. */
function AiCode({ scanId, findingId, saved }: { scanId: string; findingId: string; saved?: AiCodeSuggestion | null }) {
  const [res, setRes] = useState<AiCodeSuggestion | null>(saved ?? null)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  async function ask() {
    setBusy(true)
    setErr(null)
    try {
      setRes(await api.codeSuggestionSafeScan(scanId, findingId))
    } catch (e) {
      setErr(errorMessage(e))
    } finally {
      setBusy(false)
    }
  }
  return (
    <div className="stack" style={{ gap: 4 }} data-testid="ai-code">
      {!res || res.status === 'unavailable' || res.status === 'failed' ? (
        <button type="button" className="btn" onClick={ask} disabled={busy} data-testid="ai-code-ask">{busy ? 'Asking the AI…' : 'Ask the AI for code'}</button>
      ) : null}
      {err && <p className="small" role="alert" style={{ margin: 0 }}>{err}</p>}
      {res && (res.status === 'unavailable' || res.status === 'failed') && <p className="small muted" style={{ margin: 0 }}>{res.reason}</p>}
      {res?.status === 'none' && <p className="small muted" style={{ margin: 0 }}>The AI gave no code that passed the checks. {res.reason}</p>}
      {res?.status === 'ready' && res.fixes?.map((c, i) => (
        <div key={i}>
          <div className="small muted"><strong>AI suggestion:</strong> {c.label} <span className="muted">({c.language}, {c.confidence} confidence)</span></div>
          {c.before && <pre className="snip before">{c.before}</pre>}
          <pre className="snip after">{c.after}</pre>
          <p className="small muted" style={{ margin: 0 }}>Where: {c.where_to_apply}. {c.why_it_works}</p>
          {c.check && <p className="small muted fixcheck" data-status={c.check.status} style={{ margin: 0 }} data-testid="ai-code-check"><strong>A7 check:</strong> {CHECK_WORD[c.check.status]}. {c.check.detail}</p>}
        </div>
      ))}
      {res?.status === 'ready' && <p className="small muted" style={{ margin: 0 }}>{res.note}</p>}
    </div>
  )
}

function Detail({ m, report, scanId }: { m: PageViewMarker; report: SafeScanReport; scanId: string }) {
  const f = m.source === 'finding' ? report.findings[m.finding] : undefined
  const loc = f?.locations?.[m.location]
  const adv = m.advice ?? f?.advice
  return (
    <div className="stack viewer-detail" style={{ gap: 6 }} data-testid="viewer-detail">
      <div className="row">
        {m.n ? <strong>#{m.n}</strong> : null}
        <SeverityBadge severity={m.severity} />
        <strong>{m.title}</strong>
        {f?.verification && <Badge tone={VERIFY_TONE[f.verification.status] ?? 'neutral'} title={f.verification.detail}>{f.verification.status.replace('_', ' ')}</Badge>}
      </div>
      {(m.members?.length ?? 1) > 1 ? (
        <div className="small" data-testid="viewer-places">
          <strong>{m.members?.length} places on this page:</strong>
          <ul style={{ margin: '2px 0 0', paddingLeft: 16 }}>{m.members?.slice(0, 8).map((x, i) => <li key={i}>{x.what}{x.line ? ` (line ${x.line})` : ''}</li>)}</ul>
          {(m.members?.length ?? 0) > 8 ? <span className="muted">…and {(m.members?.length ?? 0) - 8} more, all boxed in the picture.</span> : null}
        </div>
      ) : (
        m.what && <p className="small" style={{ margin: 0 }}><strong>What is here:</strong> {m.what}</p>
      )}
      <p className="small muted" style={{ margin: 0 }}>
        {m.line ? `Source line ${m.line}. ` : ''}{m.selector ? <>Element: <span className="mono">{m.selector}</span></> : null}
      </p>
      {loc?.snippet && <pre className="snip" data-testid="viewer-snippet">{loc.snippet}</pre>}
      {f?.detail && <p className="small" style={{ margin: 0 }}><strong>Why it is an issue:</strong> {f.detail}</p>}
      {adv?.root_cause && <p className="small" style={{ margin: 0 }}><strong>Likely root cause:</strong> {adv.root_cause}</p>}
      {adv?.impact && <p className="small" style={{ margin: 0 }}><strong>Impact:</strong> {adv.impact}</p>}
      {(adv?.fix || m.fix) && <p className="small" style={{ margin: 0 }}><strong>Recommended fix:</strong> {adv?.fix ?? m.fix}</p>}
      {adv?.code.map((c, i) => (
        <div key={i}>
          <div className="small muted">{c.label}</div>
          {c.before && <pre className="snip before">{c.before}</pre>}
          <pre className="snip after">{c.after}</pre>
          {c.check && (
            <p className="small muted fixcheck" data-status={c.check.status} style={{ margin: 0 }} data-testid="fix-check">
              <strong>A7 check:</strong>{' '}
              {{ verified: 'verified by the same rule', not_fixed: 'NOT fixed by this code', side_effect: 'fixes it but causes another finding', not_checkable: 'not checkable by a rule (apply, then scan again)' }[c.check.status]}. {c.check.detail}
            </p>
          )}
        </div>
      ))}
      {f && f.severity !== 'info' && (adv?.code.length ?? 0) === 0 && <AiCode scanId={scanId} findingId={f.id} saved={f.ai_code} />}
      {f?.verification && <p className="small muted" style={{ margin: 0 }}>Verification: {f.verification.method}. {f.verification.detail}</p>}
      <AiAnalysis a={f?.ai} />
    </div>
  )
}

export function IssueViewer({ scanId, target, report, onClose }: { scanId: string; target: ViewerTarget; report: SafeScanReport; onClose: () => void }) {
  const [viewport, setViewport] = useState<'desktop' | 'mobile'>('desktop')
  const [view, setView] = useState<PageView | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(true)
  const [zoom, setZoom] = useState(0.6)
  const [sel, setSel] = useState<number | null>(null)
  const [tries, setTries] = useState(0)
  const [waited, setWaited] = useState(0)
  const pane = useRef<HTMLDivElement>(null)

  useEffect(() => {
    let alive = true
    setBusy(true)
    setErr(null)
    setView(null)
    void (async () => {
      try {
        const v = await Promise.race([
          api.pageViewSafeScan(scanId, target.page, viewport),
          new Promise<never>((_r, rej) => setTimeout(() => rej(new Error('Making this picture is taking too long. The scan itself is not affected.')), 100000)),
        ])
        if (!alive) return
        setView(v)
        if (v.status !== 'ok') { setErr(v.error ?? 'The page could not be shown.'); setOther(v.unplaced[0] ?? null); return }
        const g = groupMarkers(v.markers)
        const at = g.findIndex((x) => (x.members ?? []).some((m) => m.source === 'finding' && m.finding === target.finding && m.location === target.location))
        setSel(at >= 0 ? at : g.length ? 0 : null)
      } catch (e) {
        if (alive) setErr(errorMessage(e))
      } finally {
        if (alive) setBusy(false)
      }
    })()
    return () => { alive = false }
  }, [scanId, target.page, target.finding, target.location, viewport, tries])

  useEffect(() => {
    if (!busy) return
    setWaited(0)
    const t = setInterval(() => setWaited((w) => w + 1), 1000)
    return () => clearInterval(t)
  }, [busy, tries])

  const markers = useMemo(() => groupMarkers(view?.markers ?? []), [view])
  const chosen = sel !== null ? markers[sel] : undefined
  useEffect(() => {
    const b = chosen?.boxes?.[0]
    if (b && pane.current && typeof pane.current.scrollTo === 'function') pane.current.scrollTo({ top: Math.max(0, b.y * zoom - 80), left: Math.max(0, b.x * zoom - 80), behavior: 'smooth' })
  }, [sel, chosen, zoom])

  const others = useMemo(() => {
    const all = [...(view?.not_found ?? []), ...(view?.unplaced ?? [])]
    const seen = new Map<string, PageViewMarker & { count: number }>()
    for (const m of all) {
      const k = `${m.id ?? ''}|${m.title}|${m.reason ? 'x' : ''}`
      const g = seen.get(k)
      if (g) g.count += 1
      else seen.set(k, { ...m, count: 1 })
    }
    return [...seen.values()]
  }, [view])
  const [other, setOther] = useState<PageViewMarker | null>(null)
  const detail = other ?? chosen

  return (
    <div role="dialog" aria-modal="true" aria-label="Issue viewer" data-testid="issue-viewer" className="viewer-backdrop">
      <div className="viewer-panel">
        <div className="row viewer-bar">
          <strong style={{ flex: 1 }} data-testid="viewer-title">{shortPath(target.page)} <span className="muted small">{target.page}</span></strong>
          <button type="button" className="btn" onClick={() => setViewport('desktop')} disabled={viewport === 'desktop'}>Desktop</button>
          <button type="button" className="btn" onClick={() => setViewport('mobile')} disabled={viewport === 'mobile'}>Phone</button>
          <button type="button" className="btn" aria-label="Zoom out" onClick={() => setZoom((z) => Math.max(0.25, +(z - 0.15).toFixed(2)))}>−</button>
          <span className="small" data-testid="viewer-zoom">{Math.round(zoom * 100)}%</span>
          <button type="button" className="btn" aria-label="Zoom in" onClick={() => setZoom((z) => Math.min(3, +(z + 0.15).toFixed(2)))}>+</button>
          <button type="button" className="btn" onClick={() => view?.width && pane.current && setZoom(+((pane.current.clientWidth - 20) / view.width).toFixed(2))}>Fit width</button>
          <button type="button" className="btn" onClick={() => setZoom(1)}>100%</button>
          <button type="button" className="btn" onClick={onClose} data-testid="viewer-close">Close</button>
        </div>
        <div className="viewer-body">
          <div ref={pane} className="viewer-pane" data-testid="viewer-pane">
            {busy && <p className="muted" style={{ padding: 16 }} data-testid="viewer-loading">Opening the page in a browser and measuring where each issue is… {waited} s (a heavy page can take up to a minute)</p>}
            {err && (
              <div className="alert warn" role="alert" style={{ margin: 12 }} data-testid="viewer-error">
                <p style={{ margin: '0 0 8px' }}>{err}</p>
                <button type="button" className="btn" onClick={() => setTries((t) => t + 1)} data-testid="viewer-retry">Try again</button>
              </div>
            )}
            {view?.image && view.width && view.height && (
              <div style={{ position: 'relative', width: view.width * zoom, height: view.height * zoom }} data-testid="viewer-canvas">
                <img src={view.image} alt={`Full-page picture of ${shortPath(target.page)}`} style={{ width: '100%', height: '100%', display: 'block' }} />
                {markers.map((m, i) =>
                  (m.boxes ?? []).map((b, j) => (
                    <button
                      key={`${i}-${j}`}
                      type="button"
                      aria-label={`Issue ${m.n}: ${m.title}`}
                      data-testid={j === 0 ? `viewer-box-${m.n}` : `viewer-box-${m.n}-${j}`}
                      onClick={() => { setSel(i); setOther(null) }}
                      style={{ position: 'absolute', left: b.x * zoom, top: b.y * zoom, width: Math.max(8, b.w * zoom), height: Math.max(8, b.h * zoom), border: `${sel === i && !other ? 3 : 2}px solid ${SEV_COLOR[m.severity] ?? '#dc2626'}`, background: sel === i && !other ? 'rgba(220,38,38,.12)' : 'transparent', padding: 0, cursor: 'pointer' }}
                    >
                      <span style={{ position: 'absolute', left: -2, top: -22, background: SEV_COLOR[m.severity] ?? '#dc2626', color: '#fff', fontSize: 12, fontWeight: 700, padding: '1px 6px', borderRadius: 3 }}>{m.n}</span>
                    </button>
                  )),
                )}
              </div>
            )}
            {view?.truncated && <p className="small muted" style={{ padding: 8 }}>Only the first {view.height}px of a {view.page_height}px page are shown.</p>}
          </div>
          <div className="viewer-side" data-testid="viewer-side">
            <p className="small muted" style={{ marginTop: 0 }}>Boxes are measured on the live page from each issue's stored element. Text fields are blanked (pink). Nothing here is stored.</p>
            {view?.image && markers.length === 0 && !busy && <p className="muted small" data-testid="viewer-none">No issue on this page points at a visible element.</p>}
            <ol style={{ margin: 0, paddingLeft: 0, listStyle: 'none' }} data-testid="viewer-list">
              {markers.map((m, i) => (
                <li key={i}>
                  <button type="button" className={`linklike viewer-item ${sel === i && !other ? 'on' : ''}`} data-sev={m.severity} data-testid={`viewer-item-${m.n}`} onClick={() => { setSel(i); setOther(null) }}>
                    #{m.n} · {m.severity} · {m.title}{(m.members?.length ?? 1) > 1 ? ` (${m.members?.length} places)` : ''}
                  </button>
                </li>
              ))}
            </ol>
            {others.length > 0 && (
              <details style={{ marginTop: 8 }} data-testid="viewer-others" open={!view?.image}>
                <summary className="small">{view?.image ? 'Other issues on this page without a box' : 'Issues on this page (no picture could be made)'} ({others.length})</summary>
                <ul className="small" style={{ margin: 0, paddingLeft: 16 }}>
                  {others.map((m, i) => (
                    <li key={i}><button type="button" className="linklike" onClick={() => setOther(m)}>{m.title}{m.count > 1 ? ` (×${m.count})` : ''}</button>{m.reason ? <span className="muted"> — not found on the page</span> : <span className="muted"> — {m.kind === 'element' ? 'element' : m.kind}{m.line ? `, line ${m.line}` : ''}</span>}</li>
                  ))}
                </ul>
              </details>
            )}
            <hr />
            {detail ? <Detail m={detail} report={report} scanId={scanId} /> : <p className="muted small">Select an issue to see its explanation and fix.</p>}
          </div>
        </div>
      </div>
    </div>
  )
}
