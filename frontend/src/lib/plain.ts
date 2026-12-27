/** Helpers that turn scan data into plain, readable text (no JSON, no code) for the screen and for the downloadable report. */
import type { DesignFinding, SafeFinding, SafeFindingCategory, SafePageRow, SafeScanLevel } from '../types/api'

export const LEVEL_TEXT: Record<SafeScanLevel, { tone: 'ok' | 'warn' | 'bad'; label: string }> = {
  no_strong_risk_signals: { tone: 'ok', label: 'No strong risk signals' },
  some_concerns: { tone: 'warn', label: 'Some concerns' },
  multiple_risk_signals: { tone: 'bad', label: 'Multiple risk signals' },
}

export const SECTIONS: { key: SafeFindingCategory; title: string; hint: string }[] = [
  { key: 'trust', title: 'Trust & safety signals', hint: 'Signs that can point to a scam or a look-alike site. These are hints, not proof.' },
  { key: 'security', title: 'Security', hint: 'What anyone can see from outside: protection headers, cookies, forms, scripts and keys left in the page. Nothing was attacked.' },
  { key: 'privacy', title: 'Privacy & data', hint: 'Who else gets visitor data (trackers, third parties), cookies set before consent, and forms that ask for personal details.' },
  { key: 'performance', title: 'Speed & delay', hint: 'How long the server took to answer and how heavy each page is. Measured from our server, without drawing the page.' },
  { key: 'accessibility', title: 'Accessibility', hint: 'Whether people using screen readers or a keyboard can use the page. Read from the page text only on every page that was checked.' },
  { key: 'content', title: 'Content & readability', hint: 'How much text there is, how easy it is to read (English only), page titles, descriptions and placeholder text.' },
  { key: 'usability', title: 'Usability & navigation', hint: 'Broken links, how the site helps a visitor find things, what happens on a missing page, and contact details.' },
]

export const SEVERITY_LABEL: Record<string, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Note' }
const RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 }
export const sevRank = (s: string): number => RANK[s] ?? 0

export function shortPath(url: string): string {
  try {
    const u = new URL(url)
    const p = `${u.pathname}${u.search}`
    return p === '/' || p === '' ? 'Home page' : p.length > 70 ? `${p.slice(0, 67)}…` : p
  } catch {
    return url
  }
}

export function hostOf(url: string): string {
  try {
    return new URL(url).hostname
  } catch {
    return url
  }
}

const KEY_NAMES: Record<string, string> = {
  ttfb_ms: 'Time to first byte',
  html_bytes: 'Page size',
  url: 'Address',
  status: 'Status code',
  pages: 'Pages',
  title: 'Title',
  words: 'Words',
  kind: 'Type',
  service: 'Service',
  host: 'Host',
  hosts: 'Hosts',
  cookie: 'Cookie',
  cookies: 'Cookies',
  probe: 'Test address',
  checked: 'Checked',
  redirects_to_https: 'Redirects to a secure address',
  final_url: 'Ended at',
  strict_transport_security: 'Strict-Transport-Security',
}
export function humanKey(k: string): string {
  if (KEY_NAMES[k]) return KEY_NAMES[k]
  const s = k.replace(/[_-]+/g, ' ').trim()
  return s.charAt(0).toUpperCase() + s.slice(1)
}

export function humanValue(k: string, v: unknown): string {
  if (v === null || v === undefined || v === '') return '—'
  if (typeof v === 'boolean') return v ? 'Yes' : 'No'
  if (typeof v === 'number') {
    if (k.endsWith('_ms')) return `${Math.round(v)} ms`
    if (k.endsWith('_bytes')) return v >= 1024 ? `${(v / 1024).toFixed(1)} KB` : `${v} bytes`
    return Number.isInteger(v) ? String(v) : String(Math.round(v * 100) / 100)
  }
  if (typeof v === 'string') return v.length > 160 ? `${v.slice(0, 157)}…` : v
  if (Array.isArray(v)) return v.map((x) => humanValue(k, x)).join(', ')
  if (typeof v === 'object') return Object.entries(v as Record<string, unknown>).map(([kk, vv]) => `${humanKey(kk)}: ${humanValue(kk, vv)}`).join(' · ')
  return String(v)
}

export type EvidenceShape =
  | { kind: 'list'; items: string[] }
  | { kind: 'table'; cols: string[]; rows: string[][] }
  | { kind: 'pairs'; pairs: [string, string][] }

/** Evidence arrives as lists, tables or small records. This turns each into labelled, readable text. */
export function evidenceShape(ev: unknown): EvidenceShape | null {
  if (ev === null || ev === undefined) return null
  if (typeof ev === 'string' || typeof ev === 'number' || typeof ev === 'boolean') return { kind: 'list', items: [humanValue('', ev)] }
  if (Array.isArray(ev)) {
    if (ev.length === 0) return null
    if (ev.every((x) => x !== null && typeof x === 'object' && !Array.isArray(x))) {
      const cols: string[] = []
      for (const row of ev as Record<string, unknown>[]) for (const k of Object.keys(row)) if (!cols.includes(k) && cols.length < 6) cols.push(k)
      return { kind: 'table', cols: cols.map(humanKey), rows: (ev as Record<string, unknown>[]).slice(0, 25).map((r) => cols.map((c) => humanValue(c, r[c]))) }
    }
    return { kind: 'list', items: ev.slice(0, 25).map((x) => humanValue('', x)) }
  }
  if (typeof ev === 'object') {
    const pairs = Object.entries(ev as Record<string, unknown>).map(([k, v]) => [humanKey(k), humanValue(k, v)] as [string, string])
    return pairs.length ? { kind: 'pairs', pairs } : null
  }
  return null
}

/** Findings that matter most, worst first (notes are left out). */
export function fixFirst(findings: SafeFinding[], limit = 5): SafeFinding[] {
  return findings
    .filter((f) => f.severity !== 'info')
    .map((f, i) => ({ f, i }))
    .sort((a, b) => sevRank(b.f.severity) - sevRank(a.f.severity) || a.i - b.i)
    .slice(0, limit)
    .map((x) => x.f)
}

export const HEAT_COLS: { key: SafeFindingCategory | 'design'; label: string }[] = [
  { key: 'security', label: 'Security' },
  { key: 'privacy', label: 'Privacy' },
  { key: 'performance', label: 'Speed' },
  { key: 'accessibility', label: 'Access.' },
  { key: 'content', label: 'Content' },
  { key: 'usability', label: 'Usability' },
  { key: 'trust', label: 'Trust' },
  { key: 'design', label: 'Design' },
]

export interface HeatCell { count: number; worst: string }

/** Issues per page and area. Findings that are not tied to a page are counted in `siteWide`. */
export function heatmap(
  pages: SafePageRow[],
  findings: SafeFinding[],
  design: { page: string; severity: string; class: string }[],
): { rows: { page: SafePageRow; cells: Record<string, HeatCell> }[]; siteWide: Record<string, HeatCell> } {
  const empty = (): Record<string, HeatCell> => Object.fromEntries(HEAT_COLS.map((c) => [c.key, { count: 0, worst: 'info' }]))
  const bump = (cell: HeatCell, sev: string) => {
    cell.count += 1
    if (sevRank(sev) > sevRank(cell.worst) || cell.count === 1) cell.worst = sev
  }
  const rows = pages.filter((p) => p.ok && (p.status ?? 0) < 400).map((page) => ({ page, cells: empty() }))
  const byUrl = new Map(rows.map((r) => [r.page.url, r]))
  const siteWide = empty()
  for (const f of findings) {
    if (f.severity === 'info') continue
    const hit = (f.pages ?? []).map((u) => byUrl.get(u)).filter((x): x is NonNullable<typeof x> => !!x)
    if (hit.length === 0) bump(siteWide[f.category] ?? (siteWide[f.category] = { count: 0, worst: 'info' }), f.severity)
    for (const r of hit) bump(r.cells[f.category] ?? (r.cells[f.category] = { count: 0, worst: 'info' }), f.severity)
  }
  for (const d of design) {
    if (d.class === 'uncertain' || d.severity === 'info') continue
    const r = byUrl.get(d.page)
    if (r) bump(r.cells.design, d.severity)
    else bump(siteWide.design, d.severity)
  }
  return { rows, siteWide }
}

/** The issues behind ONE number of the page-by-page table (same rules as `heatmap`, so the list always has exactly as many items as the number says).
 * `page` null = the "whole site" row. */
export function cellIssues(
  pages: SafePageRow[],
  findings: SafeFinding[],
  design: DesignFinding[],
  page: string | null,
  area: SafeFindingCategory | 'design',
): { findings: { f: SafeFinding; index: number }[]; design: DesignFinding[] } {
  const rows = new Set(pages.filter((p) => p.ok && (p.status ?? 0) < 400).map((p) => p.url))
  const out: { f: SafeFinding; index: number }[] = []
  findings.forEach((f, index) => {
    if (f.severity === 'info' || f.category !== area) return
    const hit = (f.pages ?? []).filter((u) => rows.has(u))
    if (page === null ? hit.length === 0 : hit.includes(page)) out.push({ f, index })
  })
  const dz =
    area === 'design'
      ? design.filter((d) => d.class !== 'uncertain' && d.severity !== 'info' && (page === null ? !rows.has(d.page) : d.page === page))
      : []
  return { findings: out, design: dz }
}

export const SLOW_FIRST_BYTE_MS = 800 // the same limit the scan uses for its slow-server finding
