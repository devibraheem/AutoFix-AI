import type { Scan, ScanCounts } from '../types/api'

export const isActiveScan = (s: Pick<Scan, 'status'> | null | undefined) => s?.status === 'queued' || s?.status === 'running'

export function fmtDate(iso: string | null | undefined): string {
  if (!iso) return '—'
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString()
}

export function fmtDuration(seconds: number | null | undefined): string | null {
  if (seconds === null || seconds === undefined || Number.isNaN(seconds)) return null
  if (seconds < 1) return `${Math.round(seconds * 1000)} ms`
  if (seconds < 60) return `${seconds.toFixed(1)} s`
  return `${Math.floor(seconds / 60)} min ${Math.round(seconds % 60)} s`
}

export const fmtNum = (n: number | null | undefined): string => (n === null || n === undefined ? '—' : String(n))

export function fmtPct(n: number | null | undefined): string {
  if (n === null || n === undefined) return '—'
  return `${Math.round(n * 100)}%`
}

export function humanize(s: string | null | undefined): string {
  return s ? s.replace(/_/g, ' ') : '—'
}

export interface Totals {
  functional: number | null
  hci: number | null
  security: number | null
  performance: number | null
  falseAlarms: number | null
  verifiedRepairs: number | null
}

const sum = (xs: Array<number | null | undefined>): number | null => {
  const real = xs.filter((x): x is number => typeof x === 'number')
  return real.length ? real.reduce((a, b) => a + b, 0) : null
}

/** Sums only real (non-null) numbers; stays null when no scan reported that category. */
export function totalsFromCounts(counts: Array<ScanCounts | null | undefined>): Totals {
  const c = counts.filter((x): x is ScanCounts => Boolean(x))
  return {
    functional: sum(c.flatMap((x) => [x.functional, x.runtime_error])),
    hci: sum(c.map((x) => x.ux)),
    security: sum(c.map((x) => x.security)),
    performance: sum(c.map((x) => x.performance)),
    falseAlarms: sum(c.map((x) => x.false_alarms)),
    verifiedRepairs: sum(c.map((x) => x.verified_repairs)),
  }
}

export function isHttpUrl(s: string): boolean {
  try {
    const u = new URL(s)
    return u.protocol === 'http:' || u.protocol === 'https:'
  } catch {
    return false
  }
}

export function saveBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
