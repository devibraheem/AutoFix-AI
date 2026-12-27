/** Builds the downloadable report entirely in the browser from the scan on screen. Nothing is sent or stored anywhere.
 *  The result is ONE self-contained HTML file (no scripts, no external files) that opens in any browser and prints cleanly to PDF.
 *  Every value that came from a scanned site is escaped, and pictures are only embedded when they are our own JPEG data. */
import { HEAT_COLS, LEVEL_TEXT, SECTIONS, SEVERITY_LABEL, evidenceShape, fixFirst, heatmap, hostOf, shortPath, sevRank } from './plain'
import type { DesignFinding, SafeFinding, SafeScan, SafeScanReport } from '../types/api'

const esc = (v: unknown): string =>
  String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;')

const SEV_CLASS = (s: string) => (s === 'critical' ? 'high' : s)
const pill = (s: string) => `<span class="pill ${SEV_CLASS(s)}">${esc(SEVERITY_LABEL[s] ?? s)}</span>`
const SAFE_IMG = /^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/

const CSS = `
*{box-sizing:border-box}body{font:15px/1.55 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#1f2937;margin:0;background:#f3f4f6}
.page{max-width:900px;margin:0 auto;padding:28px 20px 60px}
.cover{background:linear-gradient(135deg,#1e3a8a,#2563eb);color:#fff;border-radius:14px;padding:30px 28px;margin-bottom:18px}
.cover h1{margin:0 0 4px;font-size:26px}.cover .url{font-size:16px;opacity:.95;word-break:break-all}.cover .meta{opacity:.85;font-size:13px;margin-top:10px}
.badge{display:inline-block;padding:4px 12px;border-radius:999px;font-weight:600;font-size:13px;margin-top:12px;background:#fff}
.badge.ok{color:#166534}.badge.warn{color:#92400e}.badge.bad{color:#991b1b}
h2{font-size:19px;margin:0 0 6px;border-bottom:2px solid #e5e7eb;padding-bottom:6px}h3{font-size:15px;margin:16px 0 4px}
section{background:#fff;border-radius:12px;padding:20px 22px;margin:14px 0;box-shadow:0 1px 2px rgba(0,0,0,.06)}
.muted{color:#6b7280}.small{font-size:13px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
.tile{border:1px solid #e5e7eb;border-radius:10px;padding:10px 12px;border-left:5px solid #9ca3af}
.tile .n{font-size:26px;font-weight:700;line-height:1.1}.tile.ok{border-left-color:#16a34a}.tile.warn{border-left-color:#f59e0b}.tile.bad{border-left-color:#dc2626}
.pill{display:inline-block;padding:1px 9px;border-radius:999px;font-size:12px;font-weight:600;margin-right:6px;color:#fff;background:#9ca3af}
.pill.high{background:#dc2626}.pill.medium{background:#f59e0b}.pill.low{background:#ca8a04}.pill.info{background:#6b7280}
.item{padding:10px 0;border-top:1px solid #f0f1f3;page-break-inside:avoid}.item:first-of-type{border-top:0}
.item p{margin:3px 0}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{border:1px solid #e5e7eb;padding:5px 8px;text-align:left;vertical-align:top;word-break:break-word}th{background:#f9fafb}
td.heat{text-align:center;font-weight:600}.heat.none{color:#cbd5e1}.heat.high{background:#fecaca}.heat.medium{background:#fed7aa}.heat.low{background:#fef08a}.heat.info{background:#e5e7eb}
.bar{display:flex;height:12px;border-radius:6px;overflow:hidden;background:#e5e7eb;min-width:120px}.bar .w{background:#1d4ed8}.bar .w.slow{background:#dc2626}.bar .r{background:#93c5fd}
.chips span{display:inline-block;border:1px solid #d1d5db;border-radius:8px;padding:4px 9px;margin:3px 4px 3px 0;background:#f9fafb}
.shot{margin:8px 0}.shot img{max-width:100%;border:1px solid #d1d5db;border-radius:6px}
.locs{margin:2px 0 4px;padding-left:20px}.locs li{margin-bottom:8px;word-break:break-word}.snip{margin-top:3px;padding:4px 8px;background:#f3f4f6;border-radius:6px;font:12px/1.4 ui-monospace,Consolas,monospace;word-break:break-all}.locs .shot img{max-width:100%;border:1px solid #e5e7eb;border-radius:6px;margin-top:4px}
.note{background:#fffbeb;border:1px solid #fde68a;border-radius:8px;padding:8px 12px;font-size:13px}
footer{margin-top:24px;font-size:12px;color:#6b7280}
@media print{body{background:#fff}.page{padding:0}section{box-shadow:none;border:1px solid #e5e7eb}.cover{-webkit-print-color-adjust:exact;print-color-adjust:exact}.pill,.heat,.bar span{-webkit-print-color-adjust:exact;print-color-adjust:exact}a{color:inherit;text-decoration:none}}
`

function where(pages: string[] | undefined): string {
  if (!pages || pages.length === 0) return '<p class="small muted">Where: the whole site (not tied to one page).</p>'
  const shown = pages.slice(0, 8).map((u) => esc(shortPath(u))).join(', ')
  return `<p class="small"><span class="muted">Where (${pages.length} page${pages.length === 1 ? '' : 's'}):</span> ${shown}${pages.length > 8 ? ` and ${pages.length - 8} more` : ''}</p>`
}

function evidence(ev: unknown): string {
  const s = evidenceShape(ev)
  if (!s) return ''
  if (s.kind === 'list') return `<ul class="small">${s.items.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>`
  if (s.kind === 'pairs') return `<table>${s.pairs.map(([k, v]) => `<tr><th style="width:35%">${esc(k)}</th><td>${esc(v)}</td></tr>`).join('')}</table>`
  return `<table><tr>${s.cols.map((c) => `<th>${esc(c)}</th>`).join('')}</tr>${s.rows.map((r) => `<tr>${r.map((c) => `<td>${esc(c)}</td>`).join('')}</tr>`).join('')}</table>`
}

const KIND_WORD: Record<string, string> = { header: 'What the server sent', cookie: 'Cookie line', element: 'Line in the page source', source: 'Line in the source', page: 'Details' }

function locations(f: SafeFinding, index: number, r: SafeScanReport): string {
  const locs = f.locations ?? []
  if (locs.length === 0) return where(f.pages)
  const pics = new Map((r.evidence?.shots ?? []).filter((x) => x.finding === index).map((x) => [x.location, x.image]))
  const total = f.locations_total ?? locs.length
  const items = locs.slice(0, 8).map((l, i) => {
    const pic = pics.get(i)
    const img = pic && SAFE_IMG.test(pic) ? `<div class="shot"><img alt="The problem on ${esc(shortPath(l.page))}, circled in red" src="${pic}"></div>` : ''
    const snip = l.snippet ? `<div class="snip"><span class="muted">${esc(KIND_WORD[l.kind] ?? 'Details')}${l.line ? `, line ${l.line}` : ''}:</span> ${esc(l.snippet)}</div>` : ''
    return `<li><span class="small"><strong>${esc(shortPath(l.page))}</strong>${l.line ? ` · line ${l.line}` : ''}</span> <span class="small">${esc(l.what)}</span>${img}${snip}</li>`
  })
  const more = total > 8 ? `<p class="small muted">${total - 8} more place${total - 8 === 1 ? '' : 's'} not listed here${f.pages && f.pages.length > 1 ? ` (the finding covers ${f.pages.length} pages)` : ''}.</p>` : ''
  return `<p class="small muted" style="margin-bottom:2px">Exact place${total === 1 ? '' : 's'} (${total}):</p><ol class="locs">${items.join('')}</ol>${more}`
}

const VERIFY_WORD: Record<string, string> = { confirmed: 'Confirmed', suspected: 'Suspected', needs_review: 'Needs review' }

const CHECK_WORD: Record<string, string> = { verified: 'verified by the same rule', not_fixed: 'NOT fixed by this code', side_effect: 'fixes it but causes another finding', not_checkable: 'not checkable by a rule (apply, then scan again)' }

function adviceHtml(f: SafeFinding): string {
  const a = f.advice
  if (!a) return ''
  const code = a.code.map((c) => `<div class="small muted">${esc(c.label)}</div>${c.before ? `<pre class="snip" style="border-left:3px solid #dc2626">${esc(c.before)}</pre>` : ''}<pre class="snip" style="border-left:3px solid #16a34a">${esc(c.after)}</pre>${c.check ? `<div class="small muted"><strong>A7 check:</strong> ${esc(CHECK_WORD[c.check.status])}. ${esc(c.check.detail)}</div>` : ''}`).join('')
  return `<div class="small" style="margin-top:4px">${a.root_cause ? `<div><strong>Likely root cause:</strong> ${esc(a.root_cause)}</div>` : ''}${a.impact ? `<div><strong>Impact:</strong> ${esc(a.impact)}</div>` : ''}<div><strong>Recommended fix:</strong> ${esc(a.fix)}</div>${code}</div>`
}

const VERDICT_WORD: Record<string, string> = { accepted: 'checked by the Skeptic: accepted', weakened: 'Skeptic: weakened', not_reviewed: 'NOT reviewed by the Skeptic', pending: 'pending review' }

function aiHtml(f: SafeFinding): string {
  const a = f.ai
  if (!a) return ''
  const refs = a.evidence_refs.map((k) => `<li><code>${esc(k)}</code>: ${esc(a.evidence[k] ?? '')}</li>`).join('')
  return `<div class="small ai"><div><strong>AI analysis for this site</strong> <span class="muted">· confidence: ${esc(a.confidence)} · ${esc(VERDICT_WORD[a.verdict] ?? a.verdict)}</span></div><div><strong>Likely root cause:</strong> ${esc(a.root_cause)}</div><div><strong>Impact:</strong> ${esc(a.impact)}</div><div><strong>Fix:</strong> ${esc(a.fix)}</div>${a.code ? `<pre class="snip" style="border-left:3px solid #6f42c1">${esc(a.code)}</pre>` : ''}${a.skeptic_note ? `<div class="muted">Skeptic: ${esc(a.skeptic_note)}</div>` : ''}<details open><summary class="muted">Evidence relied on</summary><ul>${refs}</ul></details></div>`
}

function crewHtml(r: SafeScanReport): string {
  const c = r.crew
  if (!c) return ''
  if (c.status === 'unavailable' || c.status === 'failed') return `<section><h2>AI agent crew</h2><p class="note">The AI agents did not run for this report: ${esc(c.reason ?? 'unavailable')}. Everything else in this report is rule-based and complete without them.</p></section>`
  const agents = c.agents.map((a) => `<tr><td style="white-space:nowrap"><strong>${esc(a.name)}</strong></td><td style="white-space:nowrap">${esc(a.status)}</td><td style="white-space:nowrap">${a.steps}</td><td class="small">${esc(a.role)}${a.note ? `<div class="muted">${esc(a.note)}</div>` : ''}</td></tr>`).join('')
  const brief = c.brief ? `<p><strong>${esc(c.brief.headline)}</strong></p><ol>${c.brief.actions.map((x) => `<li><strong>${esc(x.title)}</strong> (${esc(x.effort)}): ${esc(x.why)} <span class="small muted">${esc(x.finding_ids.join(', '))}</span></li>`).join('')}</ol><p class="small muted">${esc(c.brief.limits)}</p>` : ''
  const rejected = c.rejected.length ? `<h3>Claims the crew threw away (${c.rejected.length})</h3><ul class="small">${c.rejected.map((x) => `<li><code>${esc(x.finding_id)}</code> [${esc(x.stage)}] ${esc(x.reason)}</li>`).join('')}</ul>` : ''
  const trace = c.trace.slice(0, 80)
  const traceHtml = `<h3>What every agent did (${c.trace.length} steps${c.trace.length > trace.length ? `, first ${trace.length} shown` : ''})</h3><table class="small"><tr><th style="white-space:nowrap">Time</th><th style="white-space:nowrap">Agent</th><th style="white-space:nowrap">Kind</th><th>What happened</th></tr>${trace.map((t) => `<tr><td style="white-space:nowrap">${t.t.toFixed(1)} s</td><td style="white-space:nowrap">${esc(t.agent)}</td><td style="white-space:nowrap">${esc(t.kind)}</td><td>${esc(t.text)}${t.result && t.kind === 'tool' ? ` <span class="muted">→ ${esc(t.result)}</span>` : ''}${t.tokens ? ` <span class="muted">(${t.tokens} tokens)</span>` : ''}</td></tr>`).join('')}</table>`
  const path = c.graph ? ` The agents ran as a LangGraph graph: ${esc(c.graph.path.join(' → '))}.${c.revised?.length ? ` ${c.revised.length} claim(s) went back to the Investigator after an objection.` : ''}` : ''
  const sw = c.model_switches?.length ? ` The main model could not answer (${esc(c.model_switches[0].why)}); the run moved to ${esc(c.model_switches[c.model_switches.length - 1].to)}.` : ''
  const use = c.usage ? ` ${c.usage.requests} model calls, ${c.usage.total_tokens} tokens, model ${esc(c.usage.model)}.` : ''
  return `<section><h2>AI agent crew</h2><p class="small muted">Four AI agents worked on the finished scan: a Planner, an Investigator that chose tools step by step, a Skeptic that tried to break every claim, and a Reporter.${use}${path}${sw} ${c.counts.kept} analyses kept (${c.counts.accepted} accepted, ${c.counts.weakened} weakened), ${c.counts.rejected} rejected, ${c.tool_reads} page(s) re-read by the Investigator.</p><table><tr><th style="white-space:nowrap">Agent</th><th style="white-space:nowrap">Status</th><th style="white-space:nowrap">Steps</th><th>Role</th></tr>${agents}</table>${brief}${rejected}${traceHtml}<p class="small muted">${esc(c.limit)}</p></section>`
}

function finding(f: SafeFinding, index: number, r: SafeScanReport): string {
  const v = f.verification ? ` <span class="small muted">[${esc(VERIFY_WORD[f.verification.status] ?? f.verification.status)}: ${esc(f.verification.detail)}]</span>` : ''
  return `<div class="item">${pill(f.severity)}<strong>${esc(f.title)}</strong>${v}<p>${esc(f.detail)}</p>${locations(f, index, r)}${evidence(f.evidence)}${adviceHtml(f)}${aiHtml(f)}</div>`
}

function designItem(f: DesignFinding, shot: { image: string; viewport: string } | null | undefined): string {
  const img = shot && SAFE_IMG.test(shot.image) ? `<div class="shot"><img alt="${esc(f.title)}: the affected part of the page, outlined in red" src="${shot.image}"><div class="small muted">Red boxes show examples of where the problem is (${esc(shot.viewport)} width).</div></div>` : ''
  const ex = f.examples?.length ? `<p class="small"><span class="muted">Examples on the page:</span> ${f.examples.map((x) => `“${esc(x.slice(0, 40))}”`).join(', ')}</p>` : ''
  return `<div class="item">${pill(f.severity)}<strong>${esc(f.title)}</strong><p>${esc(f.detail)}</p><p class="small"><span class="muted">Page:</span> ${esc(shortPath(f.page))} · <span class="muted">Seen at:</span> ${esc(f.viewports.join(', '))}${f.rule ? ` · <span class="muted">Rule:</span> ${esc(f.rule)}` : ''}</p>${ex}${img}${f.fix ? `<p class="small"><strong>Suggested fix:</strong> ${esc(f.fix)}</p>` : ''}</div>`
}

export function buildReportHtml(scan: SafeScan, now: Date = new Date()): string {
  const r = scan.report
  const lv = LEVEL_TEXT[r.summary.level]
  const count = (items: { severity: string }[]) => items.filter((i) => i.severity !== 'info').length
  const tile = (name: string, items: { severity: string }[] | null) => {
    const n = items ? count(items) : null
    const cls = !items ? '' : items.some((i) => sevRank(i.severity) >= 3) ? 'bad' : items.some((i) => i.severity === 'medium') ? 'warn' : n === 0 ? 'ok' : ''
    return `<div class="tile ${cls}"><div class="small muted">${esc(name)}</div><div class="n">${n ?? '—'}</div><div class="small muted">${n === null ? 'not run' : n === 0 ? 'nothing found' : `issue${n === 1 ? '' : 's'} to review`}</div></div>`
  }
  const design = r.design?.status === 'completed' ? r.design : null
  const tiles = SECTIONS.map((s) => tile(s.title, r.findings.filter((f) => f.category === s.key))).join('') + tile('Design & UX', design ? design.findings.filter((d) => d.class !== 'uncertain') : null)

  const top = [...fixFirst(r.findings, 8).map((f) => ({ sev: f.severity, title: f.title, w: f.pages?.length ? f.pages.slice(0, 2).map(shortPath).join(', ') : 'Whole site' })),
    ...(design?.findings ?? []).filter((d) => d.class === 'measurable_defect' && d.severity !== 'info').map((d) => ({ sev: d.severity, title: d.title, w: shortPath(d.page) }))]
    .sort((a, b) => sevRank(b.sev) - sevRank(a.sev)).slice(0, 6)

  const tech = r.technology
  const techHtml = tech
    ? `<section><h2>What this website is built with</h2>${tech.items.length ? `<div class="chips">${tech.items.map((t) => `<span><strong>${esc(t.name)}</strong>${t.version ? ` ${esc(t.version)}` : ''} <span class="small muted">· ${esc(t.category)} · from ${esc(t.how)}</span>${t.note ? `<div class="small">${esc(t.note)}</div>` : ''}</span>`).join('')}</div>` : '<p class="muted">No known technology left a visible trace on the entered page.</p>'}
      <p class="small muted">Page standard: ${esc(tech.structure.html_version)}${tech.structure.language ? ` · language: ${esc(tech.structure.language)}` : ''}${tech.structure.headings !== undefined ? ` · ${tech.structure.headings} headings, ${tech.structure.links} links, ${tech.structure.images} images, ${tech.structure.forms} forms, ${tech.structure.scripts} scripts, ${tech.structure.stylesheets} style files on the entered page` : ''}.</p><p class="small muted">${esc(tech.note)}</p></section>`
    : ''

  const pages = r.pages ?? []
  const max = Math.max(1, ...pages.map((p) => p.total_ms ?? 0))
  const pageRows = pages.map((p) => {
    const first = Math.min(p.ttfb_ms ?? 0, p.total_ms ?? 0)
    return `<tr><td>${esc(shortPath(p.url))}${p.title ? `<div class="small muted">${esc(p.title)}</div>` : ''}</td><td>${esc(p.status ?? '—')}</td><td>${esc(p.words ?? '—')}</td><td>${esc(p.reading_ease ?? '—')}</td><td><div class="bar"><span class="w${first > 800 ? ' slow' : ''}" style="width:${(first / max) * 100}%"></span><span class="r" style="width:${(((p.total_ms ?? 0) - first) / max) * 100}%"></span></div><div class="small muted">${p.total_ms ? `${Math.round(p.total_ms)} ms (first byte ${Math.round(first)} ms)` : '—'}</div></td></tr>`
  }).join('')
  const crawlHtml = r.crawl
    ? `<section><h2>Pages that were checked (${r.crawl.pages_crawled})</h2>${r.crawl.coverage ? `<p><strong>${r.crawl.coverage.percent}% of the addresses found were read — ${r.crawl.coverage.complete && !(r.browser?.js_links_total) ? 'complete scan' : 'PARTIAL scan'}.</strong> Found ${r.crawl.coverage.discovered}; read ${r.crawl.coverage.crawled}; waiting ${r.crawl.coverage.pending}; failed ${r.crawl.coverage.failed}; skipped ${r.crawl.coverage.skipped}; duplicate ${r.crawl.coverage.duplicate}; need JavaScript ${r.crawl.coverage.js_required}; login/access blocked ${r.crawl.coverage.auth_blocked}.${r.crawl.coverage.why_not_complete ? ` Not complete: ${esc(r.crawl.coverage.why_not_complete)}.` : ''}${r.browser?.js_links_total ? ` Not complete: ${r.browser.js_links_total} more same-site address(es) appear only after JavaScript runs and were not crawled.` : ''}</p>` : ''}<p class="small">${r.crawl.pages_crawled} page${r.crawl.pages_crawled === 1 ? '' : 's'} read, ${r.crawl.links_checked} links tested${r.crawl.external_links ? `, ${r.crawl.external_links.checked} links to other sites tested once each (${r.crawl.external_links.broken} broken, ${r.crawl.external_links.unverified} could not be verified)` : ''}${r.crawl.stopped_by ? `. The crawl stopped: ${esc(r.crawl.stopped_by)}` : ''}${r.crawl.queue_left > 0 ? `. ${r.crawl.queue_left} more page(s) were found and not read` : ''}.</p>
      <table><tr><th>Page</th><th>Status</th><th>Words</th><th>Reading ease</th><th>Delay (dark = waiting for the server)</th></tr>${pageRows}</table></section>`
    : ''

  const ver = r.verification
  const verHtml = ver
    ? `<section><h2>Verification results</h2><p><strong>${ver.counts.confirmed}</strong> confirmed · <strong>${ver.counts.suspected}</strong> suspected · <strong>${ver.counts.needs_review}</strong> need review (of ${ver.total}). ${ver.pages_read_again} page(s) were read a second time${ver.browser_pages_reopened ? ` and ${ver.browser_pages_reopened} reopened in the browser` : ''}.</p><p class="small muted">Confirmed: the same problem was there again. Suspected: not there this time, so it may be temporary or a mistake. Needs review: a second reading is not possible for this kind of finding. ${esc(ver.limit)}</p></section>`
    : ''
  const br = r.browser
  const brHtml = br
    ? `<section><h2>Rendered page check (${br.pages.length} pages opened with JavaScript)</h2><table><tr><th>Page</th><th>Console errors</th><th>Script crashes</th><th>Failed files</th><th>Broken images</th><th>Text shown</th></tr>${br.pages.map((p) => `<tr><td>${esc(shortPath(p.url))}${p.error ? `<div class="small muted">Not opened: ${esc(p.error)}</div>` : ''}</td><td>${p.ok ? p.console_errors : '—'}</td><td>${p.ok ? p.script_errors : '—'}</td><td>${p.ok ? p.failed_files : '—'}</td><td>${p.ok ? p.broken_images : '—'}</td><td>${p.ok ? `${p.text_chars} chars` : '—'}</td></tr>`).join('')}</table>${br.js_links_total ? `<p class="small muted">${br.js_links_total} same-site address(es) exist only after JavaScript ran; they were listed but not crawled.</p>` : ''}${br.skipped.length ? `<p class="small muted">${br.skipped.length} page(s) were not opened (${esc(br.skipped[0].reason)}).</p>` : ''}</section>`
    : ''

  const heat = heatmap(pages, r.findings, design?.findings ?? [])
  const cellHtml = (c: { count: number; worst: string } | undefined) => `<td class="heat ${c && c.count ? SEV_CLASS(c.worst) : 'none'}">${c && c.count ? c.count : '·'}</td>`
  const heatHtml = heat.rows.length
    ? `<section><h2>Where the problems are, page by page</h2><p class="small muted">Each number is how many issues were found on that page in that area. Red is serious, orange is medium, yellow is minor.</p><table><tr><th>Page</th>${HEAT_COLS.map((c) => `<th>${esc(c.label)}</th>`).join('')}</tr>${heat.rows.map((x) => `<tr><td>${esc(shortPath(x.page.url))}</td>${HEAT_COLS.map((c) => cellHtml(x.cells[c.key])).join('')}</tr>`).join('')}<tr><td><em>Whole site</em></td>${HEAT_COLS.map((c) => cellHtml(heat.siteWide[c.key])).join('')}</tr></table></section>`
    : ''

  const sections = SECTIONS.map((s) => {
    const items = r.findings.filter((f) => f.category === s.key).sort((a, b) => sevRank(b.severity) - sevRank(a.severity))
    return `<section><h2>${esc(s.title)} (${items.length})</h2><p class="small muted">${esc(s.hint)}</p>${items.length ? items.map((f) => finding(f, r.findings.indexOf(f), r)).join('') : '<p class="muted">Nothing found by these checks.</p>'}</section>`
  }).join('')

  const classTitle: Record<DesignFinding['class'], string> = { measurable_defect: 'Measured defects', heuristic_recommendation: 'Design observations', uncertain: 'Could not be decided' }
  const designHtml = design
    ? `<section><h2>Design & usability (${design.findings.length})</h2><p class="small muted">The page was opened in a real browser at desktop, tablet and phone width. Nothing was clicked, typed or submitted. This is a rule-based review, not a test with real people.</p>
      ${design.findings.length === 0 ? '<p class="muted">No defects were measured and no observations were raised by these checks.</p>' : ''}
      ${(Object.keys(classTitle) as DesignFinding['class'][]).map((k) => { const rows = design.findings.filter((d) => d.class === k); return rows.length ? `<h3>${classTitle[k]} (${rows.length})</h3>${rows.map((d) => designItem(d, design.shots?.[design.findings.indexOf(d)])).join('')}` : '' }).join('')}
      ${design.findings.length > 0 && !design.shots ? '<p class="note">Pictures of the problems were not available when this file was made (they are shown only right after a review runs).</p>' : ''}</section>`
    : '<section><h2>Design & usability</h2><p class="muted">The design review had not run when this report was made.</p></section>'

  const notChecked = `<section><h2>What this scan did not check</h2><ul class="small">${r.not_checked.map((n) => `<li><strong>${esc(n.check)}</strong>${n.reason ? `: ${esc(n.reason)}` : ''}</li>`).join('')}</ul><h3>Limits of this report</h3><ul class="small muted">${r.limitations.map((l) => `<li>${esc(l)}</li>`).join('')}</ul>${r.third_parties.length ? `<p class="small muted">Sent to third parties for this scan: ${esc(r.third_parties.join('; '))}.</p>` : ''}</section>`

  const tls = r.tls ? (r.tls.verified ? `Secure connection verified (${r.tls.protocol ?? 'TLS'}, issued by ${r.tls.issuer ?? 'unknown'}, ${r.tls.days_left} days left)` : `Secure connection NOT verified: ${r.tls.verify_error ?? 'unknown reason'}`) : 'No secure connection was examined'
  const regDate = r.domain.registered ? new Date(r.domain.registered).toLocaleDateString() : ''
  const domain = r.domain.checked && typeof r.domain.age_days === 'number' ? `Domain registered ${regDate} (${r.domain.age_days} days ago)` : `Domain age not checked: ${r.domain.reason ?? 'no data'}`

  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Website report: ${esc(hostOf(r.final_url ?? r.url))}</title><style>${CSS}</style></head><body><div class="page">
<div class="cover"><h1>Website report</h1><div class="url">${esc(r.final_url ?? r.url)}</div><span class="badge ${lv.tone}">${esc(lv.label)}</span><div class="meta">Checked ${esc(new Date(r.checked_at).toLocaleString())} · report made ${esc(now.toLocaleString())} · made with Auto Detect &amp; Fix Simple Scan (read-only)</div></div>
<section><h2>Summary</h2><p>${esc(r.summary.text)}</p><div class="grid">${tiles}</div><p class="small muted">${esc(tls)}. ${esc(domain)}.</p></section>
${top.length ? `<section><h2>Fix these first</h2><ol>${top.map((t) => `<li>${pill(t.sev)}<strong>${esc(t.title)}</strong><div class="small muted">${esc(t.w)}</div></li>`).join('')}</ol></section>` : ''}
${techHtml}${crawlHtml}${verHtml}${crewHtml(r)}${brHtml}${heatHtml}${sections}${designHtml}${notChecked}
<footer>This file was created in your browser from the scan on your screen. Auto Detect &amp; Fix does not keep a copy. It reports what was seen on public pages; it is not a guarantee that a site is safe or free of defects.</footer></div></body></html>`
}

export function reportFileName(scan: SafeScan, now: Date = new Date(), ext: 'html' | 'pdf' = 'html'): string {
  const host = hostOf(scan.report.final_url ?? scan.report.url).replace(/[^a-z0-9.-]/gi, '_')
  return `autofix-report-${host}-${now.toISOString().slice(0, 10)}.${ext}`
}

/** Saves the report as a file in the user's own browser. Nothing leaves the page. */
export function downloadReport(scan: SafeScan): void {
  saveBlob(new Blob([buildReportHtml(scan)], { type: 'text/html;charset=utf-8' }), reportFileName(scan))
}

/** Turns the same report into a PDF (made in memory by the server for this one request, never stored) and saves it. */
export async function downloadReportPdf(scan: SafeScan, makePdf: (html: string) => Promise<Blob>): Promise<void> {
  saveBlob(await makePdf(buildReportHtml(scan)), reportFileName(scan, new Date(), 'pdf'))
}

function saveBlob(blob: Blob, name: string): void {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = name
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
