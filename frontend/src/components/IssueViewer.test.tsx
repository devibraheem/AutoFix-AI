import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { PageView, SafeScanReport } from '../types/api'

const m = { pageViewSafeScan: vi.fn(), codeSuggestionSafeScan: vi.fn() }
vi.mock('../lib/api', async (orig) => {
  const actual = await orig<typeof import('../lib/api')>()
  return { ...actual, api: new Proxy({}, { get: (_t, k: string) => (...a: unknown[]) => (m as Record<string, (...x: unknown[]) => unknown>)[k](...a) }) }
})
import { ApiError } from '../lib/api'
import { IssueViewer } from './IssueViewer'

const advice = { catalogued: true, root_cause: 'The <img> tag has no alt attribute.', impact: 'Screen-reader users get no description.', fix: 'Add a short description.', code: [{ label: 'Add alt text', language: 'html', before: '<img src="/a.png">', after: '<img alt="Describe what the picture shows" src="/a.png">', check: { status: 'verified' as const, detail: 'the rule raises the finding on the current line and not on the suggested one.' } }] }
const report = {
  findings: [
    { id: 'images_without_alt', category: 'accessibility', severity: 'medium', title: 'Images have no alt', detail: 'Static check.', evidence: null, pages: ['https://s.test/'], locations: [{ page: 'https://s.test/', kind: 'element', what: 'This image has no alt attribute.', line: 6, snippet: '<img src="/a.png">', selector: 'img[src="/a.png"]', url: null }], advice, verification: { status: 'confirmed', method: 'page re-read', detail: 'again', checked_at: 'x' } },
    { id: 'no_csp', category: 'security', severity: 'low', title: 'No CSP', detail: 'No policy.', evidence: null, pages: ['https://s.test/'], locations: [], advice: { catalogued: true, root_cause: 'none set', impact: 'xss', fix: 'add header', code: [] } },
  ],
} as unknown as SafeScanReport

const view: PageView = {
  status: 'ok', error: null, page: 'https://s.test/', viewport: 'desktop', image: 'data:image/jpeg;base64,AAAA', width: 1280, height: 900, page_height: 900, truncated: false,
  markers: [
    { source: 'finding', finding: 0, location: 0, id: 'images_without_alt', title: 'Images have no alt', severity: 'medium', kind: 'element', what: 'This image has no alt attribute.', selector: 'img[src="/a.png"]', line: 6, advice, n: 1, boxes: [{ x: 50, y: 200, w: 300, h: 120 }] },
    { source: 'design', finding: 0, location: 0, id: 'color.contrast', title: 'Low text contrast', severity: 'low', kind: 'element', what: 'Ratio 2.1:1', selector: 'p.note', line: null, fix: 'Darken the text', n: 2, boxes: [{ x: 10, y: 500, w: 200, h: 20 }] },
  ],
  not_found: [{ source: 'finding', finding: 0, location: 0, id: 'ghost', title: 'Ghost element', severity: 'high', kind: 'element', what: 'gone', selector: 'img#x', line: null, reason: 'the element was not found' }],
  unplaced: [{ source: 'finding', finding: 1, location: 0, id: 'no_csp', title: 'No CSP', severity: 'low', kind: 'header', what: 'No header', selector: null, line: null, advice: { catalogued: true, root_cause: 'none set', impact: 'xss', fix: 'add header', code: [] } }],
}

beforeEach(() => { m.pageViewSafeScan.mockReset(); m.codeSuggestionSafeScan.mockReset() })
afterEach(cleanup)

describe('IssueViewer', () => {
  it('shows the real page with numbered boxes and the full explanation of the selected issue', async () => {
    m.pageViewSafeScan.mockResolvedValue(view)
    render(<IssueViewer scanId="s1" target={{ page: 'https://s.test/', finding: 0, location: 0 }} report={report} onClose={() => undefined} />)
    expect(await screen.findByTestId('viewer-canvas')).toBeTruthy()
    expect(m.pageViewSafeScan).toHaveBeenCalledWith('s1', 'https://s.test/', 'desktop')
    expect(screen.getByTestId('viewer-box-1')).toBeTruthy()
    expect(screen.getByTestId('viewer-box-2')).toBeTruthy()
    const d = screen.getByTestId('viewer-detail').textContent ?? ''
    expect(d).toMatch(/Images have no alt/)
    expect(d).toMatch(/Likely root cause:.*no alt attribute/)
    expect(d).toMatch(/Impact:.*Screen-reader/)
    expect(d).toMatch(/Recommended fix:.*short description/)
    expect(d).toMatch(/alt="Describe what the picture shows"/)
    expect(d).toMatch(/confirmed/)
    expect(screen.getByTestId('fix-check').textContent).toMatch(/A7 check:.*verified by the same rule/)
    expect(screen.getByTestId('viewer-snippet').textContent).toBe('<img src="/a.png">')
  })

  it('selects another issue on click, and shows design issues with their fix', async () => {
    m.pageViewSafeScan.mockResolvedValue(view)
    render(<IssueViewer scanId="s1" target={{ page: 'https://s.test/' }} report={report} onClose={() => undefined} />)
    await screen.findByTestId('viewer-canvas')
    fireEvent.click(screen.getByTestId('viewer-box-2'))
    expect(screen.getByTestId('viewer-detail').textContent).toMatch(/Low text contrast.*Ratio 2.1:1.*Darken the text/s)
  })

  it('lists issues that have no box separately instead of drawing one', async () => {
    m.pageViewSafeScan.mockResolvedValue(view)
    render(<IssueViewer scanId="s1" target={{ page: 'https://s.test/' }} report={report} onClose={() => undefined} />)
    await screen.findByTestId('viewer-canvas')
    expect(screen.queryByTestId('viewer-box-3')).toBeNull()
    expect(screen.getByTestId('viewer-others').textContent).toMatch(/Ghost element.*not found on the page/)
    expect(screen.getByTestId('viewer-others').textContent).toMatch(/No CSP/)
  })

  it('zooms and reloads for the phone width', async () => {
    m.pageViewSafeScan.mockResolvedValue(view)
    render(<IssueViewer scanId="s1" target={{ page: 'https://s.test/' }} report={report} onClose={() => undefined} />)
    await screen.findByTestId('viewer-canvas')
    expect(screen.getByTestId('viewer-zoom').textContent).toBe('60%')
    fireEvent.click(screen.getByLabelText('Zoom in'))
    expect(screen.getByTestId('viewer-zoom').textContent).toBe('75%')
    fireEvent.click(screen.getByText('Phone'))
    await waitFor(() => expect(m.pageViewSafeScan).toHaveBeenCalledWith('s1', 'https://s.test/', 'mobile'))
  })

  it('shows the reason when the page cannot be shown', async () => {
    m.pageViewSafeScan.mockRejectedValueOnce(new ApiError(429, 'two page views are already being made'))
    render(<IssueViewer scanId="s1" target={{ page: 'https://s.test/' }} report={report} onClose={() => undefined} />)
    expect((await screen.findByTestId('viewer-error')).textContent).toMatch(/already being made/)
  })
})

describe('IssueViewer AI code', () => {
  const noCsp = { source: 'finding', finding: 1, location: 0, id: 'no_csp', title: 'No CSP', severity: 'low', kind: 'header', what: 'No header', selector: null, line: null, advice: { catalogued: true, root_cause: 'x', impact: 'y', fix: 'add header', code: [] }, n: 1, boxes: [{ x: 1, y: 1, w: 5, h: 5 }] }
  const target = { page: 'https://s.test/', finding: 1, location: 0 }

  it('offers the AI only when the catalogue has no code, and shows the checked result with its label', async () => {
    m.pageViewSafeScan.mockResolvedValue({ ...view, markers: [noCsp] })
    m.codeSuggestionSafeScan.mockResolvedValue({ status: 'ready', model: 'm', note: 'AI suggestion. Apply it, then scan again.', fixes: [{ label: 'Add header', language: 'header', before: '', after: 'X: y', where_to_apply: 'the server block', why_it_works: 'w', confidence: 'medium', check: { status: 'not_checkable', detail: 'no rule' } }] })
    render(<IssueViewer scanId="s1" target={target} report={report} onClose={() => undefined} />)
    fireEvent.click(await screen.findByTestId('ai-code-ask'))
    await waitFor(() => expect(m.codeSuggestionSafeScan).toHaveBeenCalledWith('s1', 'no_csp'))
    const t = (await screen.findByTestId('ai-code-check')).textContent ?? ''
    expect(t).toMatch(/AI suggestion, not checked by a rule/)
    expect(screen.getByTestId('ai-code').textContent).toMatch(/X: y/)
  })

  it('says so when the AI is not available and lets the user try again', async () => {
    m.pageViewSafeScan.mockResolvedValue({ ...view, markers: [noCsp] })
    m.codeSuggestionSafeScan.mockResolvedValue({ status: 'unavailable', reason: 'quota used up' })
    render(<IssueViewer scanId="s1" target={target} report={report} onClose={() => undefined} />)
    fireEvent.click(await screen.findByTestId('ai-code-ask'))
    expect(await screen.findByText(/quota used up/)).toBeTruthy()
    expect(screen.getByTestId('ai-code-ask')).toBeTruthy()
  })

  it('does not offer the AI where the catalogue already has code', async () => {
    m.pageViewSafeScan.mockResolvedValue(view)
    render(<IssueViewer scanId="s1" target={{ page: 'https://s.test/', finding: 0, location: 0 }} report={report} onClose={() => undefined} />)
    await screen.findByTestId('viewer-canvas')
    expect(screen.queryByTestId('ai-code-ask')).toBeNull()
  })
})

describe('IssueViewer when no picture can be made', () => {
  it('never stays blank: explains the refusal, lists every issue with its place, and offers a retry', async () => {
    const refused: PageView = {
      status: 'failed', error: 'The site refused our automated browser (HTTP 403). No picture can be made, but every issue found on this page is listed below with its exact place.', page: 'https://s.test/', viewport: 'desktop', image: null, markers: [], not_found: [],
      unplaced: [
        { source: 'finding', finding: 0, location: 0, id: 'images_without_alt', title: 'Images have no alt', severity: 'medium', kind: 'element', what: 'This image has no alt attribute.', selector: 'img[src="/a.png"]', line: 6 },
        { source: 'finding', finding: 1, location: 0, id: 'no_csp', title: 'No CSP', severity: 'low', kind: 'header', what: 'No header', selector: null, line: null },
      ],
    }
    m.pageViewSafeScan.mockResolvedValue(refused)
    render(<IssueViewer scanId="s1" target={{ page: 'https://s.test/' }} report={report} onClose={() => undefined} />)
    expect((await screen.findByTestId('viewer-error')).textContent).toMatch(/refused our automated browser \(HTTP 403\)/)
    expect(screen.getByTestId('viewer-others').textContent).toMatch(/Images have no alt.*line 6.*No CSP/s)
    expect(screen.getByTestId('viewer-detail').textContent).toMatch(/Images have no alt.*Likely root cause/s)
    expect(screen.queryByTestId('viewer-loading')).toBeNull()
    fireEvent.click(screen.getByTestId('viewer-retry'))
    await waitFor(() => expect(m.pageViewSafeScan).toHaveBeenCalledTimes(2))
  })
})

describe('IssueViewer grouping', () => {
  it('shows one issue with many boxes instead of the same issue many times', async () => {
    const many: PageView = {
      status: 'ok', error: null, page: 'https://s.test/', viewport: 'desktop', image: 'data:image/jpeg;base64,AAAA', width: 1280, height: 900, markers: [1, 2, 3].map((k) => ({ source: 'finding' as const, finding: 0, location: k, id: 'links_via_redirect', title: '84 internal links redirect', severity: 'low' as const, kind: 'element', what: `Link ${k} redirects`, selector: `a#l${k}`, line: k, n: k, boxes: [{ x: 10 * k, y: 100, w: 50, h: 20 }] })),
      not_found: [], unplaced: [],
    }
    m.pageViewSafeScan.mockResolvedValue(many)
    render(<IssueViewer scanId="s1" target={{ page: 'https://s.test/' }} report={report} onClose={() => undefined} />)
    await screen.findByTestId('viewer-canvas')
    expect(screen.getAllByTestId(/^viewer-item-/)).toHaveLength(1)
    expect(screen.getByTestId('viewer-item-1').textContent).toMatch(/84 internal links redirect \(3 places\)/)
    expect(screen.getByTestId('viewer-box-1')).toBeTruthy()
    expect(screen.getByTestId('viewer-box-1-1')).toBeTruthy()
    expect(screen.getByTestId('viewer-box-1-2')).toBeTruthy()
    expect(screen.getByTestId('viewer-places').textContent).toMatch(/3 places on this page.*Link 1 redirects.*Link 3 redirects/s)
  })
})
