import { fmtNum, type Totals } from '../lib/format'

const TILES: Array<{ key: keyof Totals; id: string; label: string }> = [
  { key: 'functional', id: 'functional', label: 'Functional Bugs' },
  { key: 'hci', id: 'hci', label: 'HCI Findings' },
  { key: 'security', id: 'security', label: 'Security Alerts' },
  { key: 'performance', id: 'performance', label: 'Performance Issues' },
  { key: 'falseAlarms', id: 'false-alarms', label: 'False Alarms' },
  { key: 'verifiedRepairs', id: 'verified-repairs', label: 'Verified Repairs' },
]

/** `totals` null (not loaded / failed) renders an em dash, never a made-up number. */
export function StatTiles({ totals, busy }: { totals: Totals | null; busy?: boolean }) {
  return (
    <div className="grid cols-3" data-testid="stat-tiles" aria-busy={busy ? 'true' : 'false'}>
      {TILES.map((t) => (
        <div className="stat-tile" key={t.id} data-testid={`stat-${t.id}`}>
          <div className="label">{t.label}</div>
          <div className="value" aria-label={`${t.label}: ${totals ? fmtNum(totals[t.key]) : 'no data'}`}>
            {totals ? fmtNum(totals[t.key]) : '—'}
          </div>
        </div>
      ))}
    </div>
  )
}
