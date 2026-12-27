import { describe, expect, it } from 'vitest'
import { buildReportHtml, reportFileName } from './reportHtml'
import { evidenceShape, fixFirst, heatmap, shortPath } from './plain'
import type { SafeFinding, SafeScan, SafeScanReport } from '../types/api'

const EVIL = '<script>alert(1)</script><img src=x onerror=alert(2)>'

function scan(over: Partial<SafeScanReport> = {}): SafeScan {
  const report: SafeScanReport = {
    report_version: 'safe-scan-2', url: 'https://site.example/', final_url: 'https://site.example/', checked_at: '2026-12-05T10:00:00Z', duration_ms: 3000, status: 'completed', error: null,
    page: { status_code: 200, title: EVIL, content_type: 'text/html', redirects: [], truncated: false, forms: 0, external_links: 0 },
    tls: { verified: true, protocol: 'TLSv1.3', issuer: 'CA', days_left: 50 }, domain: { checked: false, reason: 'test' }, reputation: { checked: false },
    measurements: {},
    findings: [
      { id: 'a', category: 'security', severity: 'high', title: EVIL, detail: EVIL, evidence: [EVIL], pages: ['https://site.example/a?x=<b>'] },
      { id: 'b', category: 'content', severity: 'info', title: 'note', detail: '', evidence: null, pages: [] },
    ],
    summary: { level: 'some_concerns', text: EVIL, trust_score: 1, counts: {}, rule: 'r' }, not_checked: [{ check: EVIL, reason: null }], limitations: [EVIL], third_parties: [],
    pages: [{ url: 'https://site.example/a?x=<b>', status: 200, title: EVIL, depth: 1, found_on: null, ttfb_ms: 50, total_ms: 100, html_kb: 1, words: 1, reading_ease: null, forms: 0, ok: true, error: null }],
    technology: { items: [{ name: EVIL, category: 'x', version: null, how: EVIL, note: null }], structure: { html_version: 'HTML5' }, note: EVIL },
    ...over,
  }
  return { id: 'x', url: report.url, final_url: report.final_url, status: 'completed', level: 'some_concerns', created_at: report.checked_at, report }
}

describe('downloadable report', () => {
  it('is one self-contained page: no script tags, no external files, and everything from the scanned site is escaped', () => {
    const html = buildReportHtml(scan())
    expect(html).not.toMatch(/<script/i)
    expect(html).not.toContain('<img src=x')
    expect(html).not.toMatch(/(src|href)=["']https?:/i)
    expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;')
    expect(html).toMatch(/Fix these first/)
    expect(html).toMatch(/What this website is built with/)
  })

  it('embeds a picture only when it is a JPEG made by us, and says when pictures were not kept', () => {
    const design = { status: 'completed' as const, error: null, seconds: 1, pages: [], counts: {}, blocked_requests: 0, requests_made: 1, limitations: [], disclaimer: null, vision: { status: 'x' },
      findings: [{ title: 'Low contrast', severity: 'medium' as const, class: 'measurable_defect' as const, check_id: 'c', rule: 'WCAG 1.4.3', rule_source: '', viewports: ['desktop'], page: 'https://site.example/', detail: 'd', selector: '#a', fix: null, heuristics: [] }] }
    const good = buildReportHtml(scan({ design: { ...design, shots: [{ image: 'data:image/jpeg;base64,AAAA', boxes: 1, viewport: 'desktop' }] } }))
    expect(good).toContain('src="data:image/jpeg;base64,AAAA"')
    const bad = buildReportHtml(scan({ design: { ...design, shots: [{ image: 'data:text/html;base64,AAAA', boxes: 1, viewport: 'desktop' }] } }))
    expect(bad).not.toContain('data:text/html')
    expect(buildReportHtml(scan({ design }))).toMatch(/Pictures of the problems were not available/)
  })

  it('puts the AI crew in the report: brief, thrown-away claims, trace, and the AI analysis under its finding, all escaped', () => {
    const ai = { finding_id: 'a', root_cause: 'cause ' + EVIL, impact: 'impact', fix: 'fix', code: 'Header set X ' + EVIL, confidence: 'medium' as const, evidence_refs: ['a:E1'], evidence: { 'a:E1': 'seen ' + EVIL }, verdict: 'weakened' as const, skeptic_note: 'guess' }
    const crew = { status: 'completed' as const, reason: null, started_at: 'x', seconds: 5, model: 'm', provider: 'gemini', agents: [{ id: 'planner' as const, name: 'Planner', role: 'plans', status: 'done' as const, steps: 1, note: '' }], graph: { engine: 'langgraph', path: ['plan', 'investigate', 'review', 'report'] }, model_switches: [{ from: 'a', to: 'b-spare', why: 'quota or rate limit used up (HTTP 429)' }], plan: null, analyses: { a: ai }, rejected: [{ finding_id: 'b', stage: 'skeptic', reason: 'not supported ' + EVIL }], brief: { headline: 'Fix a first ' + EVIL, actions: [{ title: 'Act', why: 'why', finding_ids: ['a'], effort: 'small' }], limits: 'limits' }, tool_reads: 2, injection_phrases_removed: 0, counts: { analysed: 2, kept: 1, rejected: 1, accepted: 0, weakened: 1 }, usage: { provider: 'gemini', model: 'm', requests: 5, failed_requests: 0, prompt_tokens: 1, completion_tokens: 1, total_tokens: 2, total_latency_seconds: 1 }, trace: [{ n: 1, t: 0.2, agent: 'planner' as const, kind: 'decision' as const, text: 'Priority a ' + EVIL }], limit: 'AI can be wrong.' }
    const sc = scan({ crew })
    sc.report.findings[0] = { ...sc.report.findings[0], ai }
    const html = buildReportHtml(sc)
    expect(html).toContain('AI agent crew')
    expect(html).toContain('LangGraph graph: plan → investigate → review → report')
    expect(html).toContain('the run moved to b-spare')
    expect(html).toContain('Claims the crew threw away (1)')
    expect(html).toContain('AI analysis for this site')
    expect(html).toContain('Skeptic: weakened')
    expect(html).toContain('What every agent did (1 steps)')
    expect(html).not.toContain('<script>alert(1)')
    expect(html).not.toMatch(/<img src=x onerror/)
    const off = buildReportHtml(scan({ crew: { ...crew, status: 'unavailable', reason: 'No AI model is configured' } }))
    expect(off).toContain('did not run for this report')
  })

  it('names the file after the site and the date', () => {
    expect(reportFileName(scan(), new Date('2026-12-05T10:00:00Z'))).toBe('autofix-report-site.example-2026-12-05.html')
  })
})

describe('plain-English helpers', () => {
  it('turns evidence into a list, a table or labelled rows and never into JSON text', () => {
    expect(evidenceShape(['a', 'b'])).toEqual({ kind: 'list', items: ['a', 'b'] })
    expect(evidenceShape([{ title: 'x', pages: 2 }])).toEqual({ kind: 'table', cols: ['Title', 'Pages'], rows: [['x', '2']] })
    expect(evidenceShape({ ttfb_ms: 1111.2, redirects_to_https: false })).toEqual({ kind: 'pairs', pairs: [['Time to first byte', '1111 ms'], ['Redirects to a secure address', 'No']] })
    expect(evidenceShape(null)).toBeNull()
    expect(evidenceShape([])).toBeNull()
  })

  it('shortens addresses and ranks findings worst first without notes', () => {
    expect(shortPath('https://a.test/')).toBe('Home page')
    expect(shortPath('https://a.test/x/y?z=1')).toBe('/x/y?z=1')
    const f = (id: string, severity: SafeFinding['severity']): SafeFinding => ({ id, category: 'security', severity, title: id, detail: '', evidence: null })
    expect(fixFirst([f('n', 'info'), f('l', 'low'), f('h', 'high'), f('m', 'medium')]).map((x) => x.id)).toEqual(['h', 'm', 'l'])
  })

  it('counts issues per page and keeps site-wide ones apart', () => {
    const pages = [{ url: 'https://a.test/', status: 200, title: null, depth: 0, found_on: null, ttfb_ms: 1, total_ms: 1, html_kb: 1, words: 1, reading_ease: null, forms: 0, ok: true, error: null }]
    const fs: SafeFinding[] = [
      { id: '1', category: 'security', severity: 'medium', title: 't', detail: '', evidence: null, pages: ['https://a.test/'] },
      { id: '2', category: 'security', severity: 'high', title: 't', detail: '', evidence: null, pages: [] },
      { id: '3', category: 'content', severity: 'info', title: 't', detail: '', evidence: null, pages: ['https://a.test/'] },
    ]
    const h = heatmap(pages, fs, [{ page: 'https://a.test/', severity: 'low', class: 'measurable_defect' }])
    expect(h.rows[0].cells.security).toEqual({ count: 1, worst: 'medium' })
    expect(h.rows[0].cells.content.count).toBe(0)
    expect(h.rows[0].cells.design.count).toBe(1)
    expect(h.siteWide.security).toEqual({ count: 1, worst: 'high' })
  })
})
