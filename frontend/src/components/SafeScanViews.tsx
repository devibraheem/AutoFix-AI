import { useState } from 'react'
import { SeverityBadge } from './Badge'
import { Card } from './Card'
import { useViewer } from './IssueViewer'
import { HEAT_COLS, SLOW_FIRST_BYTE_MS, cellIssues, evidenceShape, fixFirst, heatmap, hostOf, shortPath, sevRank } from '../lib/plain'
import type { DesignFinding, SafeFinding, SafeFindingCategory, SafeLocation, SafePageRow, SafeScanReport } from '../types/api'

/** Evidence as readable text: a list, a small table or label/value rows. Never raw JSON. */
export function EvidenceView({ evidence }: { evidence: unknown }) {
  const shape = evidenceShape(evidence)
  if (!shape) return null
  return (
    <details>
      <summary className="small">What was found</summary>
      {shape.kind === 'list' && (
        <ul className="small" style={{ margin: '4px 0', paddingLeft: 18, wordBreak: 'break-word' }}>{shape.items.map((x, i) => <li key={`${i}-${x}`}>{x}</li>)}</ul>
      )}
      {shape.kind === 'pairs' && (
        <dl className="small kv">{shape.pairs.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>
      )}
      {shape.kind === 'table' && (
        <div className="table-wrap">
          <table className="data small">
            <thead><tr>{shape.cols.map((c) => <th key={c}>{c}</th>)}</tr></thead>
            <tbody>{shape.rows.map((r, i) => <tr key={i}>{r.map((c, j) => <td key={j} style={{ wordBreak: 'break-word' }}>{c}</td>)}</tr>)}</tbody>
          </table>
        </div>
      )}
    </details>
  )
}

const SNIPPET_LABEL: Record<SafeLocation['kind'], string> = {
  header: 'Show what the server sent',
  cookie: 'Show the cookie line',
  element: 'Show the exact line in the page source',
  source: 'Show the exact line in the source',
  page: 'Show details',
}

/** The exact places a finding points at: page, line, what is there in words, a picture when the thing is visible. */
export function LocationList({ f, index, report }: { f: SafeFinding; index: number; report: SafeScanReport }) {
  const [all, setAll] = useState(false)
  const openViewer = useViewer()
  const locs = f.locations ?? []
  if (locs.length === 0) return <WhereList pages={f.pages} id={f.id} />
  const pics = new Map((report.evidence?.shots ?? []).filter((x) => x.finding === index).map((x) => [x.location, x.image]))
  const shown = all ? locs : locs.slice(0, 4)
  const total = f.locations_total ?? locs.length
  return (
    <div data-testid={`safe-where-${f.id}`}>
      <p className="small muted" style={{ margin: '0 0 2px' }}>
        Exact place{total === 1 ? '' : 's'} ({total}){f.pages && f.pages.length > 1 ? `, on ${f.pages.length} pages` : ''}:
      </p>
      <ol className="locs">
        {shown.map((l, i) => {
          const pic = pics.get(locs.indexOf(l))
          return (
            <li key={`${l.page}-${l.line}-${i}`} data-testid={`safe-loc-${f.id}-${i}`}>
              <span className="small">
                <a href={l.page} target="_blank" rel="noopener noreferrer">{shortPath(l.page)}</a>
                {l.line ? <span className="muted"> · line {l.line}</span> : null}
              </span>
              <span className="small"> {l.what}</span>
              {openViewer && l.page.startsWith('http') && (
                <button type="button" className="linklike small" style={{ marginLeft: 6 }} onClick={() => openViewer({ page: l.page, finding: index, location: locs.indexOf(l) })} data-testid={`safe-show-${f.id}-${i}`}>Show on page</button>
              )}
              {pic && (
                <>
                  <img className="locshot" src={pic} alt={`The problem on ${shortPath(l.page)}, circled in red`} loading="lazy" />
                  <span className="small muted">The red box marks the problem. Text boxes are blanked out (pink) so nothing typed or saved is shown.</span>
                </>
              )}
              {l.snippet && (
                <details>
                  <summary className="small">{SNIPPET_LABEL[l.kind]}</summary>
                  <pre className="snip">{l.snippet}</pre>
                </details>
              )}
            </li>
          )
        })}
      </ol>
      {locs.length > 4 && (
        <button type="button" className="linklike small" onClick={() => setAll((x) => !x)}>{all ? 'show fewer' : `show ${locs.length - 4} more`}</button>
      )}
      {total > locs.length && <p className="small muted" style={{ margin: 0 }}>Showing {locs.length} of {total} places. All {f.pages?.length ?? total} pages are listed in the page table.</p>}
    </div>
  )
}

/** Where a finding was seen, shown in plain words (page names, not just a count). */
export function WhereList({ pages, id }: { pages: string[] | undefined; id: string }) {
  const [all, setAll] = useState(false)
  if (!pages || pages.length === 0) return <p className="small muted" style={{ margin: 0 }} data-testid={`safe-where-${id}`}>Where: the whole site (not tied to one page).</p>
  const shown = all ? pages : pages.slice(0, 3)
  return (
    <p className="small" style={{ margin: 0 }} data-testid={`safe-where-${id}`}>
      <span className="muted">Where ({pages.length} page{pages.length === 1 ? '' : 's'}): </span>
      {shown.map((u, i) => <span key={u}>{i > 0 ? ', ' : ''}<a href={u} target="_blank" rel="noopener noreferrer">{shortPath(u)}</a></span>)}
      {pages.length > 3 && (
        <button type="button" className="linklike" onClick={() => setAll((x) => !x)}> {all ? 'show fewer' : `+${pages.length - 3} more`}</button>
      )}
    </p>
  )
}

export function SeverityBar({ items }: { items: { severity: string }[] }) {
  const n = { high: 0, medium: 0, low: 0, info: 0 } as Record<string, number>
  for (const i of items) n[i.severity === 'critical' ? 'high' : i.severity] = (n[i.severity === 'critical' ? 'high' : i.severity] ?? 0) + 1
  const total = items.length
  if (total === 0) return null
  const label = (['high', 'medium', 'low', 'info'] as const).filter((k) => n[k]).map((k) => `${n[k]} ${k === 'info' ? 'note' : k}`).join(', ')
  return (
    <div className="sevbar" role="img" aria-label={label} title={label}>
      {(['high', 'medium', 'low', 'info'] as const).filter((k) => n[k]).map((k) => <span key={k} className={`seg ${k}`} style={{ flexGrow: n[k] }} />)}
    </div>
  )
}

export function FixFirstCard({ r }: { r: SafeScanReport }) {
  const design = (r.design?.status === 'completed' ? r.design.findings : []).filter((d) => d.class === 'measurable_defect' && d.severity !== 'info')
  type Row = { key: string; severity: string; title: string; where: string; area: string }
  const rows: Row[] = [
    ...fixFirst(r.findings, 12).map((f) => ({ key: f.id, severity: f.severity, title: f.title, area: f.agent ?? f.category, where: whereText(f.pages) })),
    ...design.map((d) => ({ key: `d-${d.check_id}-${d.page}-${d.selector}`, severity: d.severity, title: d.title, area: 'design', where: shortPath(d.page) })),
  ]
    .sort((a, b) => sevRank(b.severity) - sevRank(a.severity))
    .slice(0, 6)
  if (rows.length === 0) return null
  return (
    <Card title="Fix these first" testId="safe-fixfirst">
      <p className="muted small" style={{ marginTop: 0 }}>The most serious things found, worst first. The full list is below.</p>
      <ol className="stack fixfirst" style={{ margin: 0, paddingLeft: 0 }}>
        {rows.map((x) => (
          <li key={x.key} data-sev={x.severity}>
            <span className="row"><SeverityBadge severity={x.severity as SafeFinding['severity']} /><strong>{x.title}</strong></span>
            <div className="small muted">{x.where}</div>
          </li>
        ))}
      </ol>
    </Card>
  )
}

function whereText(pages: string[] | undefined): string {
  if (!pages || pages.length === 0) return 'Whole site'
  return `${pages.slice(0, 2).map(shortPath).join(', ')}${pages.length > 2 ? ` and ${pages.length - 2} more` : ''}`
}

export function TechCard({ r }: { r: SafeScanReport }) {
  const t = r.technology
  if (!t) return null
  const groups = new Map<string, typeof t.items>()
  for (const it of t.items) groups.set(it.category, [...(groups.get(it.category) ?? []), it])
  const s = t.structure
  const blocks: [string, number | string | null | undefined][] = [
    ['Page standard', s.html_version], ['Language', s.language], ['Headings', s.headings], ['Links', s.links], ['Images', s.images],
    ['Forms', s.forms], ['Form fields', s.form_fields], ['Scripts', s.scripts], ['Style files', s.stylesheets], ['Embedded frames', s.embedded_frames],
  ]
  return (
    <Card title="What this website is built with" testId="safe-tech">
      {t.items.length === 0 ? (
        <p className="muted" data-testid="safe-tech-none">No known technology left a visible trace on the entered page.</p>
      ) : (
        <div className="stack">
          {[...groups.entries()].map(([cat, items]) => (
            <div key={cat}>
              <div className="small muted">{cat}</div>
              <ul className="chips" style={{ listStyle: 'none', margin: '4px 0 0', padding: 0 }}>
                {items.map((it) => (
                  <li key={it.name} className="chip" title={`Recognised from ${it.how}`} data-testid={`safe-tech-${it.name}`}>
                    <strong>{it.name}</strong>{it.version ? ` ${it.version}` : ''}
                    <span className="small muted"> · {it.how}</span>
                    {it.note && <div className="small" style={{ color: 'var(--warn, #b45309)' }}>{it.note}</div>}
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      )}
      <div className="blocks" style={{ marginTop: 12 }}>
        {blocks.filter(([, v]) => v !== undefined && v !== null && v !== '').map(([k, v]) => (
          <div key={k} className="block"><div className="num">{v}</div><div className="small muted">{k}</div></div>
        ))}
      </div>
      <p className="small muted" style={{ marginBottom: 0 }}>{t.note}</p>
    </Card>
  )
}

type HeatSel = { page: string | null; area: SafeFindingCategory | 'design' }

/** The page-by-page table. Every number is a button: it opens the exact list of issues behind it (what, where, how bad, why it was flagged, how sure). */
export function HeatmapCard({
  r,
  renderFinding,
  renderDesign,
}: {
  r: SafeScanReport
  renderFinding: (f: SafeFinding, index: number) => React.ReactNode
  renderDesign: (d: DesignFinding, index: number) => React.ReactNode
}) {
  const [sel, setSel] = useState<HeatSel | null>(null)
  const design = r.design?.status === 'completed' ? r.design.findings : []
  const { rows, siteWide } = heatmap(r.pages ?? [], r.findings, design)
  if (rows.length === 0) return null
  const same = (p: string | null, a: string) => sel !== null && sel.page === p && sel.area === a
  const cell = (c: { count: number; worst: string } | undefined, page: string | null, area: SafeFindingCategory | 'design') => {
    const n = c?.count ?? 0
    return (
      <td className={n ? `heat ${c?.worst === 'critical' ? 'high' : c?.worst}` : 'heat none'} title={n ? `${n} issue(s), worst: ${c?.worst}. Click to see them.` : 'nothing found'}>
        {n ? (
          <button type="button" className="linklike" style={{ font: 'inherit', fontWeight: same(page, area) ? 700 : 400, textDecoration: 'underline' }} aria-pressed={same(page, area)} onClick={() => setSel(same(page, area) ? null : { page, area })} data-testid={`heat-cell-${page ?? 'site'}-${area}`}>{n}</button>
        ) : '·'}
      </td>
    )
  }
  const shown = sel ? cellIssues(r.pages ?? [], r.findings, design, sel.page, sel.area) : null
  const areaLabel = sel ? (HEAT_COLS.find((c) => c.key === sel.area)?.label ?? sel.area) : ''
  const total = shown ? shown.findings.length + shown.design.length : 0
  return (
    <Card title="Where the problems are, page by page" testId="safe-heatmap">
      <p className="muted small" style={{ marginTop: 0 }}>Each number is how many issues were found on that page in that area. <strong>Click a number</strong> to see every one of those issues with the exact address, what was found, how serious it is, why it was flagged and how sure we are. Red is serious, orange is medium, yellow is minor. Issues that belong to the whole site are in the last row.</p>
      <div className="table-wrap">
        <table className="data heat-table">
          <thead><tr><th>Page</th>{HEAT_COLS.map((c) => <th key={c.key}>{c.label}</th>)}</tr></thead>
          <tbody>
            {rows.map(({ page, cells }) => (
              <tr key={page.url}><td title={page.url}>{shortPath(page.url)}</td>{HEAT_COLS.map((c) => <FragmentCell key={c.key}>{cell(cells[c.key], page.url, c.key)}</FragmentCell>)}</tr>
            ))}
            <tr><td><em>Whole site</em></td>{HEAT_COLS.map((c) => <FragmentCell key={c.key}>{cell(siteWide[c.key], null, c.key)}</FragmentCell>)}</tr>
          </tbody>
        </table>
      </div>
      {!r.design && <p className="small muted" style={{ marginBottom: 0 }}>The Design column fills in when the design review has run.</p>}
      {sel && shown && (
        <div data-testid="heat-detail" style={{ marginTop: 12, borderTop: '1px solid var(--border, #ddd)', paddingTop: 8 }}>
          <div className="row">
            <h3 style={{ fontSize: 15, margin: 0 }}>{areaLabel}: {total} issue{total === 1 ? '' : 's'} on {sel.page === null ? 'the whole site' : sel.page}</h3>
            <button type="button" className="btn small" style={{ marginLeft: 'auto' }} onClick={() => setSel(null)} data-testid="heat-close">Close</button>
          </div>
          {sel.page !== null && <p className="small" style={{ margin: '4px 0' }}><a href={sel.page} target="_blank" rel="noopener noreferrer">Open this page</a></p>}
          <ul className="stack" style={{ listStyle: 'none', margin: 0, padding: 0 }}>
            {shown.findings.map(({ f, index }) => <li key={f.id} style={{ borderBottom: '1px solid var(--border, #eee)', paddingBottom: 8 }}><ul style={{ listStyle: 'none', margin: 0, padding: 0 }}>{renderFinding(f, index)}</ul></li>)}
            {shown.design.map((d, i) => <li key={`${d.check_id}-${d.page}-${d.selector}-${i}`} style={{ borderBottom: '1px solid var(--border, #eee)', paddingBottom: 8 }}><ul style={{ listStyle: 'none', margin: 0, padding: 0 }}>{renderDesign(d, i)}</ul></li>)}
          </ul>
        </div>
      )}
    </Card>
  )
}

function FragmentCell({ children }: { children: React.ReactNode }) {
  return <>{children}</>
}

export function DelayChart({ pages }: { pages: SafePageRow[] }) {
  const rows = pages.filter((p) => p.ok && p.total_ms)
  if (rows.length === 0) return null
  const max = Math.max(...rows.map((p) => p.total_ms ?? 0), 1)
  const slowest = [...rows].sort((a, b) => (b.total_ms ?? 0) - (a.total_ms ?? 0))[0]
  return (
    <div data-testid="safe-delay-chart" style={{ marginTop: 12 }}>
      <h3 style={{ fontSize: 14, margin: '0 0 4px' }}>How long each page took</h3>
      <p className="small muted" style={{ margin: '0 0 6px' }}>
        Dark part: waiting for the server to start answering. Light part: the rest of the download. The slowest page was {shortPath(slowest.url)} ({Math.round(slowest.total_ms ?? 0)} ms). A wait over {SLOW_FIRST_BYTE_MS} ms before the first byte is treated as slow.
      </p>
      <ul className="delay" style={{ listStyle: 'none', margin: 0, padding: 0 }}>
        {rows.map((p) => {
          const first = Math.min(p.ttfb_ms ?? 0, p.total_ms ?? 0)
          return (
            <li key={p.url}>
              <span className="lbl small" title={p.url}>{shortPath(p.url)}</span>
              <span className="track" role="img" aria-label={`${shortPath(p.url)}: first byte ${Math.round(first)} ms, total ${Math.round(p.total_ms ?? 0)} ms`}>
                <span className={`wait${first > SLOW_FIRST_BYTE_MS ? ' slow' : ''}`} style={{ width: `${(first / max) * 100}%` }} />
                <span className="rest" style={{ width: `${(((p.total_ms ?? 0) - first) / max) * 100}%` }} />
              </span>
              <span className="small muted val">{Math.round(p.total_ms ?? 0)} ms</span>
            </li>
          )
        })}
      </ul>
    </div>
  )
}

export function DesignExamples({ f }: { f: DesignFinding }) {
  if (!f.examples || f.examples.length === 0) return null
  return (
    <p className="small" style={{ margin: 0 }}>
      <span className="muted">Examples on the page:</span> {f.examples.map((x) => `“${x.length > 40 ? `${x.slice(0, 37)}…` : x}”`).join(', ')}
    </p>
  )
}

export { hostOf }
