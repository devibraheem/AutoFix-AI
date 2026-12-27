import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { SafeScan, SafeScanLevel, SafeScanReport } from '../types/api'

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const m: Record<string, any> = {
  // the page starts a background job; these tests hand it a finished one built from `createSafeScan`
  startUnifiedScan: (u: string) => (m.createSafeScan(u) as Promise<unknown>).then((scan) => ({ id: 'j1', status: 'done', phase: 'analysing', pages_done: 1, pages_found: 1, current_url: null, elapsed_seconds: 1, scan })),
  getSafeScanJob: vi.fn(),
  cancelSafeScanJob: vi.fn(),
  securityEvidenceSafeScan: vi.fn(),
  createSafeScan: vi.fn(), listSafeScans: vi.fn(), getSafeScan: vi.fn(), deleteSafeScan: vi.fn(), designReviewSafeScan: vi.fn(), browserCheckSafeScan: vi.fn(), verifySafeScan: vi.fn(), safeScanReportPdf: vi.fn(), startCrewSafeScan: vi.fn(), getCrewSafeScan: vi.fn(), cancelCrewSafeScan: vi.fn(),
}

vi.mock('../lib/api', async (orig) => {
  const actual = await orig<typeof import('../lib/api')>()
  return { ...actual, api: new Proxy({}, { get: (_t, k: string) => (...a: unknown[]) => (m as Record<string, (...x: unknown[]) => unknown>)[k](...a) }) }
})

import { ApiError } from '../lib/api'
import { SafeScanPage } from './SafeScan'

function report(level: SafeScanLevel = 'some_concerns', over: Partial<SafeScanReport> = {}): SafeScanReport {
  return {
    report_version: 'safe-scan-1',
    url: 'https://shop.example',
    final_url: 'https://www.shop.example/',
    checked_at: '2026-12-05T10:00:00Z',
    duration_ms: 4200,
    status: 'completed',
    error: null,
    page: { status_code: 200, title: 'Shop', content_type: 'text/html', redirects: [{ url: 'https://shop.example', status: 301, location: '/' }, { url: 'https://www.shop.example/', status: 200, location: null }], truncated: false, forms: 1, external_links: 3 },
    tls: { verified: true, protocol: 'TLSv1.3', issuer: 'Test CA', days_left: 60 },
    domain: { checked: true, registered: '2026-12-01T00:00:00Z', age_days: 4, queried: 'shop.example' },
    reputation: { checked: false, reason: 'no Safe Browsing API key is configured on this server (SAFE_BROWSING_API_KEY)' },
    measurements: { ttfb_ms: 220, total_ms: 480, html_bytes: 40960, compressed: true, redirects: 1 },
    findings: [
      { id: 'domain_very_new', category: 'trust', severity: 'high', title: 'The domain was registered 4 day(s) ago', detail: 'Very new domains are a common trait of scam sites, but many legitimate sites are new too.', evidence: { registered: '2026-12-01' } },
      { id: 'no_csp', category: 'security', severity: 'low', title: 'No Content-Security-Policy header', detail: '', evidence: null },
      { id: 'no_lang', category: 'accessibility', severity: 'medium', title: 'The page does not declare its language', detail: 'WCAG 2.x SC 3.1.1.', evidence: null },
    ],
    summary: { level, text: level === 'no_strong_risk_signals' ? 'No strong risk signals were found by these checks. This is not a guarantee that the site is safe.' : 'Some risk signals were found. Look at them before trusting the site.', trust_score: 3, counts: {}, rule: 'level is derived only from the trust findings' },
    not_checked: [{ check: 'Brand impersonation / visual clone detection', reason: 'not implemented' }, { check: 'Google Safe Browsing', reason: 'no key' }],
    limitations: ['Read-only: one GET per page hop from our server’s location.'],
    third_parties: ['rdap.org (the domain name is sent to look up its registration)'],
    ...over,
  }
}

const scanOf = (id: string, rep: SafeScanReport): SafeScan => ({ id, url: rep.url, final_url: rep.final_url, status: rep.status, level: rep.summary.level, created_at: '2026-12-05T10:00:00Z', report: rep })
const wrap = () => (
  <MemoryRouter>
    <SafeScanPage />
  </MemoryRouter>
)

beforeEach(() => {
  Object.values(m).forEach((f) => typeof f.mockReset === 'function' && f.mockReset())
  m.listSafeScans.mockResolvedValue([])
  m.securityEvidenceSafeScan.mockResolvedValue({ shots: [], pages_visited: 0, candidates: 0, skipped: [] })
})

describe('Safe Scan page', () => {
  it('has no tick and no notice, shows the empty history and keeps Scan disabled until a URL is typed', async () => {
    render(wrap())
    expect(screen.queryByTestId('safe-authorized')).toBeNull()
    expect(screen.queryByTestId('safe-terms')).toBeNull()
    expect(await screen.findByTestId('safe-history-empty')).toBeTruthy()
    const btn = screen.getByTestId('safe-submit') as HTMLButtonElement
    expect(btn.disabled).toBe(true)
    fireEvent.change(screen.getByTestId('safe-url'), { target: { value: '  example.com ' } })
    expect(btn.disabled).toBe(false)
  })

  it('scans the trimmed URL and shows the level, the facts, the findings by category, what was not checked and the limitations', async () => {
    m.createSafeScan.mockResolvedValue(scanOf('s1', report()))
    render(wrap())
    fireEvent.change(screen.getByTestId('safe-url'), { target: { value: '  shop.example ' } })
    fireEvent.click(screen.getByTestId('safe-submit'))
    expect(await screen.findByTestId('safe-result')).toBeTruthy()
    expect(m.createSafeScan).toHaveBeenCalledWith('shop.example')
    expect(screen.getByTestId('safe-level').textContent).toBe('Some concerns')
    expect(screen.getByTestId('safe-tls').textContent).toMatch(/verified.*Test CA.*60 days left/)
    expect(screen.getByTestId('safe-domain').textContent).toMatch(/4 days ago/)
    expect(screen.getByTestId('safe-reputation').textContent).toMatch(/not checked/i)
    expect(screen.getByTestId('safe-section-trust').textContent).toMatch(/registered 4 day/)
    expect(screen.getByTestId('safe-section-security').textContent).toMatch(/No Content-Security-Policy/)
    expect(screen.getByTestId('safe-section-accessibility').textContent).toMatch(/language/)
    expect(screen.getByTestId('safe-section-performance').textContent).toMatch(/Nothing found/)
    expect(screen.getByTestId('safe-measurements').textContent).toMatch(/First byte 220 ms.*compressed/)
    expect(screen.getByTestId('safe-not-checked').textContent).toMatch(/Brand impersonation.*not implemented/)
    expect(screen.getByTestId('safe-not-checked').textContent).toMatch(/Limitations/)
    expect(screen.getByTestId('safe-not-checked').textContent).toMatch(/rdap\.org/)
    await waitFor(() => expect(m.listSafeScans).toHaveBeenCalledTimes(2))
  })

  it('starts the scan with just the URL and shows every stage and every active agent, including skipped ones with the reason', async () => {
    const pipeline = [
      { id: 'crawl', name: 'Crawler and page analysers', level: 'read_only' as const, does: 'x', status: 'completed' as const, detail: null, seconds: 4 },
      { id: 'orchestrator', name: 'Orchestrator + A1 + A5 + A2 + A3 + A4', level: 'authorized' as const, does: 'x', status: 'completed' as const, detail: '2 finding(s); scan completed', seconds: 90 },
      { id: 'crew', name: 'AI crew', level: 'read_only' as const, does: 'x', status: 'skipped' as const, detail: 'No AI model is configured', seconds: 0 },
    ]
    const deep = { scan_id: 'x1', status: 'completed', error: null, findings: 2, agents: [
      { agent_id: 'a1_functional', state: 'completed', detail: null, findings_count: 2 },
      { agent_id: 'a3_security', state: 'skipped', detail: 'ZAP is not installed', findings_count: null },
    ] }
    const base = scanOf('u1', report('some_concerns', { pipeline, deep, authorized: true }))
    const start = vi.fn().mockResolvedValue({ id: 'ju', status: 'done', phase: 'done', pages_done: 1, pages_found: 1, current_url: null, elapsed_seconds: 1, scan: base })
    const orig = m.startUnifiedScan
    m.startUnifiedScan = start
    try {
      render(wrap())
      fireEvent.change(screen.getByTestId('safe-url'), { target: { value: 'shop.example' } })
      fireEvent.click(screen.getByTestId('safe-submit'))
      await screen.findByTestId('safe-pipeline')
      expect(start).toHaveBeenCalledWith('shop.example')
      expect(screen.getByTestId('safe-stage-crew').textContent).toMatch(/skipped.*No AI model is configured/s)
      expect(screen.getByTestId('safe-deep-a1_functional').textContent).toMatch(/A1 Functional.*completed.*2 finding/s)
      expect(screen.getByTestId('safe-deep-a3_security').textContent).toMatch(/skipped.*ZAP is not installed/s)
    } finally {
      m.startUnifiedScan = orig
    }
  })

  it('shows A6 fix proposals and A7 live re-test verdicts, including what cannot be re-tested', async () => {
    const fixes = { mode: 'live' as const, host: 'shop.example', not_covered: 1, note: 'A6 text is advice, not an applied change.', items: [
      { finding_id: 'f1', title: 'Broken link', category: 'functional', severity: 'medium', validation_status: 'confirmed_bug', a6: { source: 'rule_based', summary: 'Rule-based guidance.', fixes: [{ title: 'Fix or remove the broken link', likelihood: 'high', detail: 'Check the route exists.' }] }, a7: { method: 'GET the failing address again', outcome: 'still_reproducible' as const, detail: 'the address answered 404 now' } },
      { finding_id: 'f2', title: 'Button does nothing', category: 'functional', severity: 'high', validation_status: 'confirmed_bug', a6: { source: 'llm', summary: 'Add a handler.', fixes: [{ title: 'Wire the click', likelihood: 'medium', detail: 'Attach onClick.' }] }, a7: { method: null, outcome: 'not_retestable' as const, detail: 'needs clicks' } },
    ] }
    const orig = m.startUnifiedScan
    m.startUnifiedScan = vi.fn().mockResolvedValue({ id: 'jf', status: 'done', phase: 'done', pages_done: 1, pages_found: 1, current_url: null, elapsed_seconds: 1, scan: scanOf('fx1', report('some_concerns', { fixes })) })
    render(wrap())
    fireEvent.change(screen.getByTestId('safe-url'), { target: { value: 'shop.example' } })
    fireEvent.click(screen.getByTestId('safe-submit'))
    await screen.findByTestId('safe-fixes')
    expect(screen.getByTestId('safe-fix-f1').textContent).toMatch(/Broken link.*still reproducible on the live site.*404.*rule-based advice.*Fix or remove/s)
    expect(screen.getByTestId('safe-fix-f2').textContent).toMatch(/not re-tested in this scan.*AI model.*Wire the click/s)
    expect(screen.getByTestId('safe-fixes').textContent).toMatch(/1 more finding/)
    m.startUnifiedScan = orig
  })

  it('keeps waiting when the server cannot be reached for a moment and shows the finished report when it is back', async () => {
    const job = (status: string, extra: object = {}) => ({ id: 'jn', status, phase: 'orchestrator', pages_done: 1, pages_found: 1, current_url: null, elapsed_seconds: 3, scan_id: 'n1', ...extra })
    const orig = m.startUnifiedScan
    m.startUnifiedScan = vi.fn().mockResolvedValue(job('running'))
    m.getSafeScanJob.mockRejectedValueOnce(new ApiError(0, 'Network error')).mockRejectedValueOnce(new ApiError(0, 'Network error')).mockResolvedValue(job('done', { scan: scanOf('n1', report()) }))
    try {
      render(wrap())
      fireEvent.change(screen.getByTestId('safe-url'), { target: { value: 'shop.example' } })
      fireEvent.click(screen.getByTestId('safe-submit'))
      await screen.findByTestId('safe-result')
      expect(screen.queryByTestId('safe-error')).toBeNull()
      expect(screen.queryByTestId('safe-reconnecting')).toBeNull()
    } finally {
      m.startUnifiedScan = orig
    }
  })

  it('shows live crawl counters while scanning, labels a stopped crawl as partial and continues it without a new URL', async () => {
    const orig = m.startUnifiedScan
    const cov = { discovered: 40, crawled: 12, pending: 25, processing: 3, failed: 1, skipped: 2, skip_reasons: { 'disallowed by robots.txt': 2 } }
    m.startUnifiedScan = vi.fn().mockResolvedValue({ id: 'jc', status: 'running', phase: 'crawling', pages_done: 12, pages_found: 40, current_url: null, elapsed_seconds: 2, coverage: cov, crawl_id: 'c1' })
    const partial = scanOf('p1', report('some_concerns', { crawl_job: { id: 'c1', status: 'partial', resumable: true, resumed: false } }))
    m.getSafeScanJob.mockResolvedValueOnce({ id: 'jc', status: 'running', phase: 'crawling', pages_done: 12, pages_found: 40, current_url: null, elapsed_seconds: 3, coverage: cov, crawl_id: 'c1' }).mockResolvedValue({ id: 'jc', status: 'done', phase: 'done', pages_done: 12, pages_found: 40, current_url: null, elapsed_seconds: 4, scan: partial })
    m.resumeCrawl = vi.fn().mockResolvedValue({ id: 'jd', status: 'done', phase: 'done', pages_done: 40, pages_found: 40, current_url: null, elapsed_seconds: 1, scan: scanOf('p2', report()) })
    try {
      render(wrap())
      fireEvent.change(screen.getByTestId('safe-url'), { target: { value: 'shop.example' } })
      fireEvent.click(screen.getByTestId('safe-submit'))
      expect((await screen.findByTestId('live-coverage-pending')).textContent).toMatch(/25/)
      expect(screen.getByTestId('live-coverage-reasons').textContent).toMatch(/robots/)
      expect((await screen.findByTestId('safe-partial')).textContent).toMatch(/not a complete scan/i)
      fireEvent.click(screen.getByTestId('safe-continue'))
      await waitFor(() => expect(m.resumeCrawl).toHaveBeenCalledWith('c1'))
      await waitFor(() => expect(screen.queryByTestId('safe-partial')).toBeNull())
    } finally {
      m.startUnifiedScan = orig
    }
  })

  it('shows the A7 re-test queue with Pending, Running, Completed and Failed while the scan runs', async () => {
    const orig = m.startUnifiedScan
    const re = [
      { finding_id: 'a', title: 'Broken link', kind: 'http', status: 'completed', attempts: 1, outcome: 'still_reproducible', detail: 'answered 404 now' },
      { finding_id: 'b', title: 'Low contrast', kind: 'browser', status: 'running', attempts: 1, outcome: null, detail: null },
      { finding_id: 'c', title: 'No CSP', kind: 'http', status: 'pending', attempts: 0, outcome: null, detail: null },
      { finding_id: 'd', title: 'Odd', kind: 'http', status: 'failed', attempts: 3, outcome: 'error', detail: 'no answer' },
    ]
    m.startUnifiedScan = vi.fn().mockResolvedValue({ id: 'jq', status: 'running', phase: 'repair', pages_done: 1, pages_found: 1, current_url: null, elapsed_seconds: 2, retests: re })
    m.getSafeScanJob.mockResolvedValue({ id: 'jq', status: 'done', phase: 'done', pages_done: 1, pages_found: 1, current_url: null, elapsed_seconds: 3, scan: scanOf('q1', report()) })
    try {
      render(wrap())
      fireEvent.change(screen.getByTestId('safe-url'), { target: { value: 'shop.example' } })
      fireEvent.click(screen.getByTestId('safe-submit'))
      const q = await screen.findByTestId('retest-queue')
      expect(q.textContent).toMatch(/Pending.*No CSP/)
      expect(q.textContent).toMatch(/Running.*Low contrast.*real browser/)
      expect(q.textContent).toMatch(/Completed.*Broken link/)
      expect(q.textContent).toMatch(/Failed.*Odd.*try 3/)
    } finally {
      m.startUnifiedScan = orig
    }
  })

  it('shows the visitor card: what the site asks for, four plain questions with their status, and whether A3 took part', async () => {
    const vs = {
      verdict: 'attention',
      asks_for: ['email address', 'payment card'],
      a3: { ran: true, state: 'completed', detail: null },
      note: 'These are passive checks ... They cannot prove that a site never misuses data.',
      questions: [
        { id: 'in_transit', question: 'Is what I type protected on its way to the site?', status: 'attention', summary: 'A serious problem was found.', items: [{ finding_id: 'a', title: 'Card form is not encrypted', severity: 'high', source: 'read-only scan', pages: [] }] },
        { id: 'third_parties', question: 'Can other companies or outside code get at my data?', status: 'concern', summary: '1 point(s) to be aware of.', items: [{ finding_id: 'b', title: 'Script from another domain', severity: 'low', source: 'A3 passive security agent', pages: [] }] },
        { id: 'session', question: 'Can my login or session be taken over?', status: 'ok', summary: 'No problem was found by these checks.', items: [] },
        { id: 'legitimate', question: 'Does this site look legitimate?', status: 'ok', summary: 'No problem was found by these checks.', items: [] },
      ],
    }
    m.createSafeScan.mockResolvedValue(scanOf('v1', report('some_concerns', { visitor_safety: vs } as Partial<SafeScanReport>)))
    render(wrap())
    fireEvent.change(screen.getByTestId('safe-url'), { target: { value: 'shop.example' } })
    fireEvent.click(screen.getByTestId('safe-submit'))
    await screen.findByTestId('safe-result')
    expect(screen.getByTestId('safe-visitor-verdict').textContent).toMatch(/serious problem/i)
    expect(screen.getByTestId('safe-visitor-asks').textContent).toMatch(/email address, payment card/)
    expect(screen.getByTestId('safe-visitor-in_transit').textContent).toMatch(/Card form is not encrypted/)
    expect(screen.getByTestId('safe-visitor-third_parties').textContent).toMatch(/A3 passive security agent/)
    expect(screen.getByTestId('safe-visitor-session').textContent).toMatch(/No problem was found/)
    expect(screen.getByTestId('safe-visitor-a3').textContent).toMatch(/A3\) took part.*cannot prove/s)
  })

  it('after a server restart (job forgotten, 404) it shows the scan that was already saved and says so', async () => {
    const orig = m.startUnifiedScan
    m.startUnifiedScan = vi.fn().mockResolvedValue({ id: 'jr', status: 'running', phase: 'crawling', pages_done: 0, pages_found: 0, current_url: null, elapsed_seconds: 1 })
    m.getSafeScanJob.mockResolvedValueOnce({ id: 'jr', status: 'running', phase: 'browser', pages_done: 1, pages_found: 1, current_url: null, elapsed_seconds: 5, scan_id: 'r1' }).mockRejectedValue(new ApiError(404, 'scan job not found'))
    m.getSafeScan.mockResolvedValue(scanOf('r1', report()))
    try {
      render(wrap())
      fireEvent.change(screen.getByTestId('safe-url'), { target: { value: 'shop.example' } })
      fireEvent.click(screen.getByTestId('safe-submit'))
      await screen.findByTestId('safe-result')
      expect(m.getSafeScan).toHaveBeenCalledWith('r1')
      expect(screen.getByTestId('safe-notice').textContent).toMatch(/server restarted/i)
    } finally {
      m.startUnifiedScan = orig
    }
  })

  it('gives up with the real error only after the server stayed unreachable for a long time', async () => {
    const orig = m.startUnifiedScan
    m.startUnifiedScan = vi.fn().mockResolvedValue({ id: 'jd', status: 'running', phase: 'crawling', pages_done: 0, pages_found: 0, current_url: null, elapsed_seconds: 1 })
    m.getSafeScanJob.mockRejectedValue(new ApiError(0, 'Network error: cannot reach the Auto Detect & Fix API (Failed to fetch)'))
    try {
      render(wrap())
      fireEvent.change(screen.getByTestId('safe-url'), { target: { value: 'shop.example' } })
      fireEvent.click(screen.getByTestId('safe-submit'))
      expect((await screen.findByTestId('safe-error')).textContent).toMatch(/Failed to fetch/)
      expect(m.getSafeScanJob.mock.calls.length).toBeGreaterThan(3)
    } finally {
      m.startUnifiedScan = orig
    }
  })

  it('page-by-page numbers open the exact issues behind them, with the same count as the number', async () => {
    m.startUnifiedScan = (u: string) => (m.createSafeScan(u) as Promise<unknown>).then((scan) => ({ id: 'jh', status: 'done', phase: 'done', pages_done: 1, pages_found: 1, current_url: null, elapsed_seconds: 1, scan }))
    const rep = report('some_concerns', {
      pages: [{ url: 'https://shop.example/', status: 200, title: 'Shop', depth: 0, found_on: null, ttfb_ms: 100, total_ms: 200, html_kb: 10, words: 100, reading_ease: 60, forms: 0, ok: true, error: null }],
      findings: [
        { id: 'no_csp', category: 'security', severity: 'medium', title: 'No Content-Security-Policy header', detail: 'The page does not say which scripts may run.', evidence: ['header absent'], agent: 'security', pages: ['https://shop.example/'] },
        { id: 'no_xfo', category: 'security', severity: 'low', title: 'Page can be framed', detail: 'No X-Frame-Options.', evidence: null, agent: 'security', pages: ['https://shop.example/'] },
        { id: 'slow', category: 'performance', severity: 'low', title: 'Slow server', detail: 'x', evidence: null, agent: 'performance', pages: ['https://shop.example/'] },
        { id: 'site_wide', category: 'security', severity: 'low', title: 'Site-wide thing', detail: 'x', evidence: null, agent: 'security', pages: [] },
      ],
    })
    m.createSafeScan.mockResolvedValue(scanOf('h1', rep))
    render(wrap())
    fireEvent.change(screen.getByTestId('safe-url'), { target: { value: 'shop.example' } })
    fireEvent.click(screen.getByTestId('safe-submit'))
    await screen.findByTestId('safe-heatmap')
    expect(screen.queryByTestId('heat-detail')).toBeNull()
    const n = screen.getByTestId('heat-cell-https://shop.example/-security')
    expect(n.textContent).toBe('2')
    fireEvent.click(n)
    const d = screen.getByTestId('heat-detail')
    expect(d.textContent).toMatch(/Security: 2 issues on https:\/\/shop\.example\//)
    expect(d.textContent).toMatch(/No Content-Security-Policy header/)
    expect(d.textContent).toMatch(/Page can be framed/)
    expect(d.textContent).not.toMatch(/Slow server|Site-wide thing/)
    fireEvent.click(screen.getByTestId('heat-cell-site-security'))
    expect(screen.getByTestId('heat-detail').textContent).toMatch(/1 issue on the whole site.*Site-wide thing/s)
    fireEvent.click(screen.getByTestId('heat-close'))
    expect(screen.queryByTestId('heat-detail')).toBeNull()
  })

  it('never calls a clean result "safe": it says no strong risk signals and repeats that this is not a guarantee', async () => {
    m.createSafeScan.mockResolvedValue(scanOf('s2', report('no_strong_risk_signals')))
    render(wrap())
    fireEvent.change(screen.getByTestId('safe-url'), { target: { value: 'example.com' } })
    fireEvent.click(screen.getByTestId('safe-submit'))
    expect((await screen.findByTestId('safe-level')).textContent).toBe('No strong risk signals')
    expect(screen.getByTestId('safe-summary-text').textContent).toMatch(/not a guarantee/i)
  })

  it('shows the multiple-risk level', async () => {
    m.createSafeScan.mockResolvedValue(scanOf('s3', report('multiple_risk_signals')))
    render(wrap())
    fireEvent.change(screen.getByTestId('safe-url'), { target: { value: 'bad.example' } })
    fireEvent.click(screen.getByTestId('safe-submit'))
    expect((await screen.findByTestId('safe-level')).textContent).toBe('Multiple risk signals')
  })

  it('shows the server refusal in plain words and no result', async () => {
    m.createSafeScan.mockRejectedValue(new ApiError(403, "url not allowed: 'localhost' resolves to a non-public address (127.0.0.1); only public internet hosts can be inspected"))
    render(wrap())
    fireEvent.change(screen.getByTestId('safe-url'), { target: { value: 'http://localhost' } })
    fireEvent.click(screen.getByTestId('safe-submit'))
    expect((await screen.findByTestId('safe-error')).textContent).toMatch(/only public internet hosts/)
    expect(screen.queryByTestId('safe-result')).toBeNull()
    expect((screen.getByTestId('safe-submit') as HTMLButtonElement).disabled).toBe(false)
  })

  it('an unreachable site is shown with its reason while the domain and reputation facts are still displayed', async () => {
    m.createSafeScan.mockResolvedValue(scanOf('s4', report('some_concerns', { status: 'unreachable', error: 'timed out after 10s while reading dead.example', final_url: null, tls: null, page: { status_code: null, title: null, content_type: null, redirects: [], truncated: false, forms: null, external_links: null } })))
    render(wrap())
    fireEvent.change(screen.getByTestId('safe-url'), { target: { value: 'dead.example' } })
    fireEvent.click(screen.getByTestId('safe-submit'))
    expect((await screen.findByTestId('safe-unreachable')).textContent).toMatch(/timed out after 10s/)
    expect(screen.getByTestId('safe-domain').textContent).toMatch(/4 days ago/)
  })

  it('history rows can be reopened and deleted', async () => {
    m.listSafeScans.mockResolvedValue([{ id: 'h1', url: 'https://old.example', final_url: null, status: 'completed', level: 'some_concerns', created_at: '2026-12-04T10:00:00Z' }])
    m.getSafeScan.mockResolvedValue(scanOf('h1', report()))
    m.deleteSafeScan.mockResolvedValue(undefined)
    render(wrap())
    fireEvent.click(await screen.findByTestId('safe-open-h1'))
    expect(await screen.findByTestId('safe-result')).toBeTruthy()
    expect(m.getSafeScan).toHaveBeenCalledWith('h1')
    m.listSafeScans.mockResolvedValue([])
    fireEvent.click(screen.getByTestId('safe-delete-h1'))
    await waitFor(() => expect(m.deleteSafeScan).toHaveBeenCalledWith('h1'))
    await waitFor(() => expect(screen.queryByTestId('safe-result')).toBeNull())
    expect(await screen.findByTestId('safe-history-empty')).toBeTruthy()
  })

  it('runs the design review after the quick scan and shows measured defects, observations and a scorecard', async () => {
    const base = scanOf('d1', report())
    const design = { status: 'completed' as const, error: null, seconds: 12, pages: [{ url: 'https://shop.example/', title: 'Shop', viewports: { desktop: { ok: true, error: null }, tablet: { ok: true, error: null }, mobile: { ok: true, error: null } } }], counts: {}, blocked_requests: 0, requests_made: 9, limitations: ['A2 does not click, type or submit.'], disclaimer: null, vision: { status: 'not_requested' },
      findings: [
        { title: 'Low text contrast', severity: 'medium' as const, class: 'measurable_defect' as const, check_id: 'color.contrast', rule: 'WCAG 1.4.3', rule_source: 'WCAG', viewports: ['desktop'], page: 'https://shop.example/', detail: 'Ratio 2.1:1', selector: 'p.note', fix: 'Darken the text colour', heuristics: [] },
        { title: 'Heading structure issues', severity: 'low' as const, class: 'heuristic_recommendation' as const, check_id: 'hierarchy.heading_structure', rule: '', rule_source: '', viewports: ['desktop', 'mobile'], page: 'https://shop.example/', detail: 'No h1', selector: '', fix: null, heuristics: [] },
      ] }
    m.createSafeScan.mockResolvedValue(base)
    m.designReviewSafeScan.mockResolvedValue({ ...base, report: { ...base.report, design } })
    render(wrap())
    fireEvent.change(screen.getByTestId('safe-url'), { target: { value: 'shop.example' } })
    fireEvent.click(screen.getByTestId('safe-submit'))
    await screen.findByTestId('safe-result')
    fireEvent.click(await screen.findByTestId('safe-design-run'))
    expect(await screen.findByTestId('safe-design-group-measurable_defect')).toBeTruthy()
    expect(m.designReviewSafeScan).toHaveBeenCalledWith('d1')
    expect(screen.getByTestId('safe-design-group-measurable_defect').textContent).toMatch(/Low text contrast.*Darken the text colour/s)
    expect(screen.getByTestId('safe-design-group-heuristic_recommendation').textContent).toMatch(/Heading structure/)
    expect(screen.getByTestId('safe-design-meta').textContent).toMatch(/1 page measured at desktop, tablet, mobile/)
    expect(screen.getByTestId('safe-score-design').textContent).toMatch(/2.*issues to review/)
    expect(screen.getByTestId('safe-score-trust').textContent).toMatch(/1.*issue to review/)
  })

  it('runs the rendered page check after the scan and lists what only a browser can see', async () => {
    const base = scanOf('b1', report())
    const browser = { pages: [{ url: 'https://shop.example/', ok: true, error: null, status: 200, console_errors: 2, script_errors: 1, failed_files: 3, broken_images: 1, text_chars: 820, links_only_after_script: 4 }], skipped: [], js_links: ['https://shop.example/only-after-js'], js_links_total: 1, seconds: 14 }
    m.createSafeScan.mockResolvedValue(base)
    m.browserCheckSafeScan.mockResolvedValue({ ...base, report: { ...base.report, browser } })
    m.designReviewSafeScan.mockRejectedValue(new ApiError(500, 'skip'))
    render(wrap())
    fireEvent.change(screen.getByTestId('safe-url'), { target: { value: 'shop.example' } })
    fireEvent.click(screen.getByTestId('safe-submit'))
    await screen.findByTestId('safe-result')
    fireEvent.click(await screen.findByTestId('safe-browser-run'))
    expect((await screen.findByTestId('safe-browser-meta')).textContent).toMatch(/1 page opened in 14 s.*1 same-site address\(es\) exist only after JavaScript/s)
    expect(m.browserCheckSafeScan).toHaveBeenCalledWith('b1')
    expect(screen.getByTestId('safe-browser-table').textContent).toMatch(/shop\.example.*2.*1.*3.*1.*820 chars/s)
  })

  it('verifies the findings after the scan and marks each one confirmed or suspected', async () => {
    const base = scanOf('v1', report())
    const first = base.report.findings[0]
    const verified = { ...base, report: { ...base.report, findings: base.report.findings.map((f, i) => ({ ...f, verification: i === 0 ? { status: 'confirmed' as const, method: 'page re-read with the same rule', detail: '1 of 1 page(s) read again showed the same problem.', checked_at: 'x' } : { status: 'suspected' as const, method: 'link re-request', detail: 'answered normally this time', checked_at: 'x' } })), verification: { counts: { confirmed: 1, suspected: base.report.findings.length - 1, needs_review: 0 }, total: base.report.findings.length, pages_read_again: 1, browser_pages_reopened: 0, seconds: 3, checked_at: 'x', limit: 'Same server, same rules.' } } }
    m.createSafeScan.mockResolvedValue(base)
    m.browserCheckSafeScan.mockRejectedValue(new ApiError(502, 'skip'))
    m.verifySafeScan.mockResolvedValue(verified)
    m.designReviewSafeScan.mockRejectedValue(new ApiError(500, 'skip'))
    render(wrap())
    fireEvent.change(screen.getByTestId('safe-url'), { target: { value: 'shop.example' } })
    fireEvent.click(screen.getByTestId('safe-submit'))
    await screen.findByTestId('safe-result')
    fireEvent.click(await screen.findByTestId('safe-verify-run'))
    expect((await screen.findByTestId('safe-verify-summary')).textContent).toMatch(/1.*confirmed.*suspected/s)
    expect(m.verifySafeScan).toHaveBeenCalledWith('v1')
    expect(screen.getByTestId(`safe-verify-${first.id}`).textContent).toBe('Confirmed')
  })

  it('keeps the report and shows the reason when the rendered page check fails', async () => {
    const base = scanOf('b2', report())
    m.createSafeScan.mockResolvedValue(base)
    m.browserCheckSafeScan.mockRejectedValue(new ApiError(502, 'browser unavailable'))
    m.designReviewSafeScan.mockRejectedValue(new ApiError(500, 'skip'))
    render(wrap())
    fireEvent.change(screen.getByTestId('safe-url'), { target: { value: 'shop.example' } })
    fireEvent.click(screen.getByTestId('safe-submit'))
    await screen.findByTestId('safe-result')
    fireEvent.click(await screen.findByTestId('safe-browser-run'))
    expect((await screen.findByTestId('safe-browser-error')).textContent).toMatch(/browser unavailable/)
    expect(screen.getByTestId('safe-result')).toBeTruthy()
  })

  it('keeps the quick report and shows the reason when the design review fails', async () => {
    const base = scanOf('d2', report())
    m.createSafeScan.mockResolvedValue(base)
    m.designReviewSafeScan.mockRejectedValue(new ApiError(500, 'browser unavailable'))
    render(wrap())
    fireEvent.change(screen.getByTestId('safe-url'), { target: { value: 'shop.example' } })
    fireEvent.click(screen.getByTestId('safe-submit'))
    await screen.findByTestId('safe-result')
    fireEvent.click(await screen.findByTestId('safe-design-run'))
    expect((await screen.findByTestId('safe-design-error')).textContent).toMatch(/browser unavailable/)
    expect(screen.getByTestId('safe-result')).toBeTruthy()
    fireEvent.click(screen.getByTestId('safe-design-run'))
    await waitFor(() => expect(m.designReviewSafeScan).toHaveBeenCalledTimes(2))
  })

  it('does not offer the design review for a page that could not be read', async () => {
    m.createSafeScan.mockResolvedValue(scanOf('d3', report('some_concerns', { status: 'unreachable', error: 'timeout' })))
    render(wrap())
    fireEvent.change(screen.getByTestId('safe-url'), { target: { value: 'down.example' } })
    fireEvent.click(screen.getByTestId('safe-submit'))
    expect(await screen.findByTestId('safe-unreachable')).toBeTruthy()
    expect(m.designReviewSafeScan).not.toHaveBeenCalled()
  })

  it('shows what each agent did, the pages that were crawled and on which pages a finding was seen', async () => {
    const base = scanOf('c1', report('some_concerns', {
      findings: [
        { id: 'broken_links', category: 'usability', severity: 'medium', title: '3 link(s) on this site lead to an error', detail: 'Checked with a single GET each.', evidence: null, agent: 'usability', pages: ['https://shop.example/a', 'https://shop.example/b'] },
        { id: 'trackers_present', category: 'privacy', severity: 'low', title: '2 known tracking services load on this site', detail: 'Google Analytics', evidence: null, agent: 'privacy', pages: [] },
        { id: 'hard_to_read', category: 'content', severity: 'low', title: '1 page is very difficult to read', detail: 'Flesch', evidence: null, agent: 'content', pages: ['https://shop.example/terms'] },
      ],
      agents: [
        { id: 'crawler', name: 'Crawler', does: 'Follows links.', status: 'completed', findings: 0, detail: '3 page(s) read, 5 link(s) checked', checks: [] },
        { id: 'privacy', name: 'Privacy & data', does: 'Trackers.', status: 'completed', findings: 1, detail: null, checks: ['tracker and advertising hosts'] },
        { id: 'hci', name: 'Design & usability (HCI, UI, UX)', does: 'Real browser.', status: 'pending', findings: 0, detail: 'runs after this report', checks: [] },
      ],
      crawl: { requested_pages: 12, pages_crawled: 3, stopped_by: null, queue_left: 0, robots: { found: true, sitemaps: [] }, sitemap_urls: 0, skipped: [{ url: 'https://shop.example/private/', reason: 'disallowed by robots.txt' }], links_checked: 5, external_links_seen: 2, js_files_read: 1, errors: [] },
      pages: [
        { url: 'https://shop.example/', status: 200, title: 'Shop', depth: 0, found_on: null, ttfb_ms: 100, total_ms: 150, html_kb: 12, words: 300, reading_ease: 62.5, forms: 1, ok: true, error: null },
        { url: 'https://shop.example/terms', status: 200, title: 'Terms', depth: 1, found_on: 'https://shop.example/', ttfb_ms: 90, total_ms: 130, html_kb: 30, words: 900, reading_ease: 24, forms: 0, ok: true, error: null },
      ],
    }))
    m.createSafeScan.mockResolvedValue(base)
    m.designReviewSafeScan.mockRejectedValue(new ApiError(500, 'skip'))
    render(wrap())
    fireEvent.change(screen.getByTestId('safe-url'), { target: { value: 'shop.example' } })
    fireEvent.click(screen.getByTestId('safe-submit'))
    expect((await screen.findByTestId('safe-agent-privacy')).textContent).toMatch(/Privacy & data.*completed.*1 finding.*tracker and advertising hosts/s)
    expect(screen.getByTestId('safe-agents').textContent).toMatch(/No AI model writes or changes these findings/)
    expect(screen.getByTestId('safe-agent-hci').textContent).toMatch(/pending/)
    expect(screen.getByTestId('safe-crawl-summary').textContent).toMatch(/3 pages read of at most 12.*5 internal links tested.*robots\.txt was found and obeyed.*2 link\(s\) to other sites were counted but not opened/)
    expect(screen.getByTestId('safe-pages-table').textContent).toMatch(/shop\.example\/terms.*900.*24/s)
    expect(screen.getByTestId('safe-crawl').textContent).toMatch(/private\/.*disallowed by robots\.txt/s)
    expect(screen.getByTestId('safe-section-usability').textContent).toMatch(/Where \(2 pages\).*\/a.*\/b/)
    expect(screen.getByTestId('safe-where-trackers_present').textContent).toMatch(/whole site/)
    expect(screen.getByTestId('safe-section-privacy').textContent).toMatch(/tracking services/)
    expect(screen.getByTestId('safe-section-content').textContent).toMatch(/difficult to read/)
    expect(screen.getByTestId('safe-score-usability').textContent).toMatch(/1.*issue to review/)
    expect(screen.getByTestId('safe-score-privacy').textContent).toMatch(/1.*issue to review/)
  })

  it('collapses a long list of design findings to 6 and expands on request', async () => {
    const base = scanOf('t1', report())
    const mk = (n: number) => ({ title: `Low contrast ${n}`, severity: 'low' as const, class: 'measurable_defect' as const, check_id: 'color.contrast', rule: '', rule_source: '', viewports: ['desktop'], page: `https://shop.example/p${n}`, detail: 'd', selector: `p.n${n}`, fix: null, heuristics: [] })
    const design = { status: 'completed' as const, error: null, seconds: 5, pages: [{ url: 'https://shop.example/', title: 'S', viewports: { desktop: { ok: true, error: null } } }], counts: {}, blocked_requests: 0, requests_made: 3, limitations: [], disclaimer: null, vision: { status: 'not_requested' }, findings: Array.from({ length: 10 }, (_v, n) => mk(n)) }
    m.createSafeScan.mockResolvedValue(base)
    m.designReviewSafeScan.mockResolvedValue({ ...base, report: { ...base.report, design } })
    render(wrap())
    fireEvent.change(screen.getByTestId('safe-url'), { target: { value: 'shop.example' } })
    fireEvent.click(screen.getByTestId('safe-submit'))
    await screen.findByTestId('safe-result')
    fireEvent.click(await screen.findByTestId('safe-design-run'))
    const group = await screen.findByTestId('safe-design-group-measurable_defect')
    expect(group.querySelectorAll('li').length).toBe(6)
    fireEvent.click(screen.getByTestId('safe-design-toggle-measurable_defect'))
    expect(screen.getByTestId('safe-design-group-measurable_defect').querySelectorAll('li').length).toBe(10)
  })
})


describe('Safe Scan report in plain English', () => {
  const rich = () => report('some_concerns', {
    findings: [
      { id: 'mixed_content', category: 'security', severity: 'medium', title: 'Insecure files on a secure page', detail: 'Loaded over http.', evidence: ['http://cdn.example/jquery.js'], agent: 'security', pages: ['https://shop.example/', 'https://shop.example/cart'] },
      { id: 'slow_ttfb', category: 'performance', severity: 'low', title: 'The server was slow to answer', detail: 'Over 800 ms.', evidence: { ttfb_ms: 1111.2, html_bytes: 51294 }, agent: 'performance', pages: ['https://shop.example/'] },
      { id: 'duplicate_titles', category: 'content', severity: 'low', title: 'Pages share a title', detail: 'x', evidence: [{ title: 'shop', pages: 2 }], agent: 'content', pages: [] },
    ],
    pages: [
      { url: 'https://shop.example/', status: 200, title: 'Shop', depth: 0, found_on: null, ttfb_ms: 1111, total_ms: 1600, html_kb: 50, words: 300, reading_ease: 60, forms: 1, ok: true, error: null },
      { url: 'https://shop.example/cart', status: 200, title: 'Cart', depth: 1, found_on: 'https://shop.example/', ttfb_ms: 100, total_ms: 200, html_kb: 10, words: 200, reading_ease: 70, forms: 0, ok: true, error: null },
    ],
    technology: {
      items: [{ name: 'jQuery', category: 'Script library', version: '1.9.1', how: 'a script or style file named jquery', note: 'This version is older than 3.5.0.' }, { name: 'nginx', category: 'Web server', version: '1.18.0', how: 'the Server response header', note: null }],
      structure: { html_version: 'HTML5', headings: 4, links: 20, images: 8, forms: 1, form_fields: 3, scripts: 5, stylesheets: 2, embedded_frames: 0, language: 'en' },
      note: 'Recognised from visible traces only.',
    },
  })

  it('shows evidence as readable text with no JSON, the technology, a page-by-page table, a delay chart and a fix-first list', async () => {
    m.createSafeScan.mockResolvedValue(scanOf('p1', rich()))
    m.designReviewSafeScan.mockRejectedValue(new ApiError(500, 'skip'))
    render(wrap())
    fireEvent.change(screen.getByTestId('safe-url'), { target: { value: 'shop.example' } })
    fireEvent.click(screen.getByTestId('safe-submit'))
    expect(await screen.findByTestId('safe-tech')).toBeTruthy()
    const body = screen.getByTestId('safe-result').textContent ?? ''
    expect(body).not.toMatch(/[{}]|\[\s*"|":/)
    expect(screen.getByTestId('safe-section-performance').textContent).toMatch(/Time to first byte.*1111 ms.*Page size.*50\.1 KB/s)
    expect(screen.getByTestId('safe-tech-jQuery').textContent).toMatch(/jQuery 1\.9\.1.*older than 3\.5\.0/s)
    expect(screen.getByTestId('safe-tech').textContent).toMatch(/nginx 1\.18\.0.*Server response header/s)
    expect(screen.getByTestId('safe-heatmap').textContent).toMatch(/Home page.*\/cart.*Whole site/s)
    expect(screen.getByTestId('safe-delay-chart').textContent).toMatch(/slowest page was Home page \(1600 ms\)/)
    expect(screen.getByTestId('safe-fixfirst').textContent).toMatch(/Insecure files on a secure page/)
    expect(screen.getByTestId('safe-where-mixed_content').textContent).toMatch(/Home page, \/cart/)
  })

  it('saves a report file from the browser, also while a step is still running, and says what is still missing', async () => {
    const created: Blob[] = []
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined)
    const url = Object.assign(globalThis.URL, { createObjectURL: vi.fn((b: Blob) => (created.push(b), 'blob:x')), revokeObjectURL: vi.fn() })
    m.createSafeScan.mockResolvedValue(scanOf('p2', rich()))
    let finish: (v: unknown) => void = () => undefined
    m.designReviewSafeScan.mockReturnValue(new Promise((r) => { finish = r }))
    render(wrap())
    fireEvent.change(screen.getByTestId('safe-url'), { target: { value: 'shop.example' } })
    fireEvent.click(screen.getByTestId('safe-submit'))
    fireEvent.click(await screen.findByTestId('safe-design-run'))
    const btn = (await screen.findByTestId('safe-download')) as HTMLButtonElement
    expect(btn.disabled).toBe(false)
    expect((screen.getByTestId('safe-download-pdf') as HTMLButtonElement).disabled).toBe(false)
    expect(screen.getByTestId('safe-result').textContent).toMatch(/Some steps are still running \(.*design review.*\)\. You can download now/)
    finish(scanOf('p2', rich()))
    await waitFor(() => expect(screen.getByTestId('safe-result').textContent).not.toMatch(/Some steps are still running/))
    fireEvent.click(screen.getByTestId('safe-download'))
    expect(url.createObjectURL).toHaveBeenCalledTimes(1)
    const html = await created[0].text()
    expect(html).toMatch(/<h1>Website report<\/h1>/)
    expect(html).toMatch(/Fix these first/)
    expect(created[0].type).toMatch(/text\/html/)
  })

  it('makes a PDF through the server for this one click and shows a plain message if that fails', async () => {
    const created: Blob[] = []
    const names: string[] = []
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) { names.push(this.download) })
    Object.assign(globalThis.URL, { createObjectURL: vi.fn((b: Blob) => (created.push(b), 'blob:y')), revokeObjectURL: vi.fn() })
    m.createSafeScan.mockResolvedValue(scanOf('p3', rich()))
    m.designReviewSafeScan.mockResolvedValue(scanOf('p3', rich()))
    m.safeScanReportPdf.mockResolvedValueOnce(new Blob(['%PDF-1.4'], { type: 'application/pdf' }))
    render(wrap())
    fireEvent.change(screen.getByTestId('safe-url'), { target: { value: 'shop.example' } })
    fireEvent.click(screen.getByTestId('safe-submit'))
    await waitFor(() => expect((screen.getByTestId('safe-download-pdf') as HTMLButtonElement).disabled).toBe(false))
    fireEvent.click(screen.getByTestId('safe-download-pdf'))
    await waitFor(() => expect(names.some((n) => n.endsWith('.pdf'))).toBe(true))
    expect(m.safeScanReportPdf.mock.calls[0][0]).toMatch(/<h1>Website report<\/h1>/)
    m.safeScanReportPdf.mockRejectedValueOnce(new Error('boom'))
    fireEvent.click(screen.getByTestId('safe-download-pdf'))
    expect((await screen.findByTestId('safe-pdf-error')).textContent).toMatch(/could not be made/)
  })

  it('shows the exact place of a security problem: page, line, a sentence, the quoted line and the picture once it is ready', async () => {
    const JPEG = 'data:image/jpeg;base64,/9j/4AAQSkZJRg=='
    const base = report('some_concerns', {
      findings: [
        { id: 'password_on_http', category: 'trust', severity: 'high', title: 'A password field is on a page that is not encrypted', detail: 'Sent in clear text.', evidence: null, agent: 'security', pages: ['https://shop.example/login'],
          locations: [{ page: 'https://shop.example/login', kind: 'element', what: 'A password box on a page that is not encrypted.', line: 119, snippet: '<input type="password" id="passw">', selector: 'input#passw', url: null }], locations_total: 1 },
        { id: 'no_csp', category: 'security', severity: 'low', title: 'No Content-Security-Policy header', detail: '', evidence: null, agent: 'security', pages: ['https://shop.example/', 'https://shop.example/cart'],
          locations: [
            { page: 'https://shop.example/', kind: 'header', what: "This page's reply has no Content-Security-Policy header.", line: null, snippet: 'Sent with this page: server: nginx', selector: null, url: null },
            { page: 'https://shop.example/cart', kind: 'header', what: "This page's reply has no Content-Security-Policy header.", line: null, snippet: 'Sent with this page: server: nginx', selector: null, url: null },
          ], locations_total: 2 },
      ],
    })
    m.createSafeScan.mockResolvedValue(scanOf('x1', base))
    m.designReviewSafeScan.mockResolvedValue(scanOf('x1', base))
    m.securityEvidenceSafeScan.mockResolvedValue({ shots: [{ finding: 0, location: 0, image: JPEG, boxes: 1, viewport: 'desktop' }], pages_visited: 1, candidates: 1, skipped: [] })
    render(wrap())
    fireEvent.change(screen.getByTestId('safe-url'), { target: { value: 'shop.example' } })
    fireEvent.click(screen.getByTestId('safe-submit'))
    const row = await screen.findByTestId('safe-loc-password_on_http-0')
    expect(row.textContent).toMatch(/\/login/)
    expect(row.textContent).toMatch(/line 119/)
    expect(row.textContent).toMatch(/A password box on a page that is not encrypted/)
    await waitFor(() => expect(row.querySelector('img.locshot')?.getAttribute('src')).toBe(JPEG))
    expect(screen.getByTestId('safe-loc-no_csp-1').textContent).toMatch(/\/cart/)
    expect(screen.getByTestId('safe-loc-no_csp-1').querySelector('img')).toBeNull() // a missing header has nothing to circle
    expect(m.securityEvidenceSafeScan).toHaveBeenCalledWith('x1')
  })

  it('shows progress while a whole-site scan runs and then the finished report', async () => {
    const orig = m.startUnifiedScan
    const job = (status: string, done: number, extra: object = {}) => ({ id: 'j9', status, phase: 'crawling', pages_done: done, pages_found: 40, current_url: 'https://shop.example/cart', elapsed_seconds: 3, ...extra })
    m.startUnifiedScan = vi.fn().mockResolvedValue(job('running', 5))
    m.getSafeScanJob.mockResolvedValueOnce(job('running', 17)).mockResolvedValue(job('done', 40, { scan: scanOf('j9', report()) }))
    m.designReviewSafeScan.mockResolvedValue(scanOf('j9', report()))
    try {
      render(wrap())
      fireEvent.change(screen.getByTestId('safe-url'), { target: { value: 'shop.example' } })
      fireEvent.click(screen.getByTestId('safe-submit'))
      const p = await screen.findByTestId('safe-progress')
      expect(p.textContent).toMatch(/Reading the pages of the site/)
      expect(p.textContent).toMatch(/\d+ pages? read/)
      await screen.findByTestId('safe-result')
      expect(screen.queryByTestId('safe-progress')).toBeNull()
    } finally {
      m.startUnifiedScan = orig
    }
  })
  it('runs the AI agent crew after verification, shows its live trace step by step and attaches the AI analysis to the finding', async () => {
    const base = scanOf('c1', report())
    const analysis = { finding_id: 'no_csp', root_cause: 'The server likely sends no Content-Security-Policy header.', impact: 'Injected scripts are not restricted.', fix: 'Add a Content-Security-Policy header on the web server.', code: "Header set Content-Security-Policy \"default-src 'self'\"", confidence: 'high' as const, evidence_refs: ['no_csp:E1', 'read1'], evidence: { 'no_csp:E1': 'seen on https://shop.example/', read1: 'https://shop.example/: status=200; content-security-policy=MISSING' }, verdict: 'accepted' as const, skeptic_note: 'The header is shown as MISSING.' }
    const agents = (st: string) => (['planner', 'investigator', 'skeptic', 'reporter'] as const).map((id) => ({ id, name: id[0].toUpperCase() + id.slice(1), role: `${id} role`, status: st as 'done', steps: 1, note: '' }))
    const result = { status: 'completed' as const, reason: null, started_at: 'x', seconds: 21, model: 'gemini-test', provider: 'gemini', agents: agents('done'), plan: null, analyses: { no_csp: analysis }, rejected: [{ finding_id: 'no_lang', stage: 'skeptic', reason: 'The cause is only a guess.' }], graph: { engine: 'langgraph', path: ['plan', 'investigate', 'review', 'revise', 'review', 'report'] }, revised: [{ finding_id: 'no_csp', first_objection: 'Generic.', outcome: 'kept after revision (re-reviewed)' }], model_switches: [{ from: 'gemini-main', to: 'gemini-spare', why: 'quota or rate limit used up (HTTP 429)' }], brief: { headline: 'Fix the missing header first.', actions: [{ title: 'Add a CSP header', why: 'Restricts scripts.', finding_ids: ['no_csp'], effort: 'small' }], limits: 'Two pages were read.' }, tool_reads: 1, injection_phrases_removed: 0, counts: { analysed: 2, kept: 1, rejected: 1, accepted: 1, weakened: 0 }, usage: { provider: 'gemini', model: 'gemini-test', requests: 6, failed_requests: 0, prompt_tokens: 1000, completion_tokens: 200, total_tokens: 1200, total_latency_seconds: 9 }, trace: [], limit: 'Written by an AI model; it can be wrong.' }
    const t1 = { n: 1, t: 0.5, agent: 'planner' as const, kind: 'decision' as const, text: 'Priority no_csp: highest severity.' }
    const t2 = { n: 2, t: 3.1, agent: 'investigator' as const, kind: 'tool' as const, text: 'read_page https://shop.example/ - check the header', tool: 'read_page', result: 'status=200; content-security-policy=MISSING' }
    const t3 = { n: 3, t: 9.0, agent: 'skeptic' as const, kind: 'rejected' as const, text: 'Rejected the analysis of no_lang: guess.' }
    const withAi = { ...base, report: { ...base.report, crew: { ...result, trace: [t1, t2, t3] }, findings: base.report.findings.map((f) => (f.id === 'no_csp' ? { ...f, ai: analysis } : f)) } }
    m.createSafeScan.mockResolvedValue(base)
    m.browserCheckSafeScan.mockRejectedValue(new ApiError(502, 'skip'))
    m.verifySafeScan.mockRejectedValue(new ApiError(500, 'skip'))
    m.designReviewSafeScan.mockRejectedValue(new ApiError(500, 'skip'))
    m.startCrewSafeScan.mockResolvedValue({ status: 'running', agents: agents('working'), trace: [t1], trace_total: 1, crew: null })
    m.getCrewSafeScan
      .mockResolvedValueOnce({ status: 'running', agents: agents('working'), trace: [t2], trace_total: 2, crew: null })
      .mockResolvedValue({ status: 'completed', agents: agents('done'), trace: [t3], trace_total: 3, crew: { ...result, trace: [t1, t2, t3] }, scan: withAi })
    render(wrap())
    fireEvent.change(screen.getByTestId('safe-url'), { target: { value: 'shop.example' } })
    fireEvent.click(screen.getByTestId('safe-submit'))
    await screen.findByTestId('safe-result')
    fireEvent.click(await screen.findByTestId('crew-run'))
    expect(await screen.findByTestId('safe-crew')).toBeTruthy()
    await waitFor(() => expect(m.startCrewSafeScan).toHaveBeenCalledWith('c1'))
    expect((await screen.findByTestId('crew-trace-2')).textContent).toMatch(/read_page.*content-security-policy=MISSING/s)
    expect((await screen.findByTestId('crew-trace-3')).textContent).toMatch(/REJECTED/)
    expect(m.getCrewSafeScan).toHaveBeenCalledWith('c1', 1)
    expect((await screen.findByTestId('crew-brief')).textContent).toMatch(/Fix the missing header first.*Add a CSP header/s)
    expect(screen.getByTestId('crew-counts').textContent).toMatch(/1.*analyses kept.*1 accepted.*1.*rejected.*6 model calls/s)
    expect(screen.getByTestId('crew-rejected').textContent).toMatch(/no_lang.*skeptic.*only a guess/s)
    expect(screen.getByTestId('crew-graph').textContent).toMatch(/LangGraph path: plan → investigate → review → revise → review → report.*1 claim\(s\) sent back.*1 survived/s)
    expect(screen.getByTestId('crew-switch').textContent).toMatch(/quota or rate limit used up.*gemini-spare/s)
    const ai = screen.getByTestId('ai-analysis-no_csp')
    expect(ai.textContent).toMatch(/AI analysis for this site.*confidence: high.*Skeptic: accepted|checked by the Skeptic: accepted/s)
    expect(ai.textContent).toMatch(/Header set Content-Security-Policy/)
    expect(screen.getByTestId('safe-finding-no_csp').contains(ai)).toBe(true)
  })

  it('says plainly that the AI agents did not run when no model is available and keeps the rule-based report', async () => {
    const base = scanOf('c2', report())
    m.createSafeScan.mockResolvedValue(base)
    m.browserCheckSafeScan.mockRejectedValue(new ApiError(502, 'skip'))
    m.verifySafeScan.mockRejectedValue(new ApiError(500, 'skip'))
    m.designReviewSafeScan.mockRejectedValue(new ApiError(500, 'skip'))
    m.startCrewSafeScan.mockResolvedValue({ status: 'unavailable', reason: 'No AI model is configured (LLM_PROVIDER=none).', agents: [], trace: [], trace_total: 0, crew: null })
    render(wrap())
    fireEvent.change(screen.getByTestId('safe-url'), { target: { value: 'shop.example' } })
    fireEvent.click(screen.getByTestId('safe-submit'))
    await screen.findByTestId('safe-result')
    fireEvent.click(await screen.findByTestId('crew-run'))
    expect((await screen.findByTestId('crew-unavailable')).textContent).toMatch(/No AI model is configured.*complete without them/s)
    expect(screen.getByTestId('safe-section-security')).toBeTruthy()
    expect(screen.queryByTestId('ai-analysis-no_csp')).toBeNull()
  })
})
