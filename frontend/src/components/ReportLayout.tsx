import { useState } from 'react'
import { Link, NavLink, Outlet, useParams } from 'react-router-dom'
import { api, errorMessage } from '../lib/api'
import { fmtDate, saveBlob } from '../lib/format'
import { useAsync } from '../lib/hooks'
import { StatusBadge } from './Badge'
import { Card } from './Card'
import { ErrorState } from './ErrorState'
import { SkeletonBlock } from './Skeleton'

const REPORT_TABS = [
  { to: 'live', label: 'Live' },
  { to: 'functional', label: 'Functional' },
  { to: 'hci', label: 'HCI & UX' },
  { to: 'security', label: 'Security' },
  { to: 'performance', label: 'Performance' },
  { to: 'aibv', label: 'AIBV' },
  { to: 'repairs', label: 'Repair Center' },
  { to: 'verification', label: 'Verification' },
]

export function ReportTabs({ scanId }: { scanId: string }) {
  return (
    <nav className="tabs" aria-label="Scan report sections" data-testid="report-tabs">
      {REPORT_TABS.map((t) => (
        <NavLink key={t.to} to={`/app/scans/${scanId}/${t.to}`} className={({ isActive }) => `tab ${isActive ? 'active' : ''}`} data-testid={`tab-${t.to}`}>
          {t.label}
        </NavLink>
      ))}
    </nav>
  )
}

export function ReportLayout() {
  const { id = '' } = useParams()
  const scan = useAsync(() => api.getScan(id), [id])
  const [busy, setBusy] = useState<'json' | 'pdf' | null>(null)
  const [dlError, setDlError] = useState<string | null>(null)

  const download = async (kind: 'json' | 'pdf') => {
    setBusy(kind)
    setDlError(null)
    try {
      const blob = await api.downloadReport(id, kind)
      saveBlob(blob, `autofix-report-${id}.${kind}`)
    } catch (e) {
      setDlError(errorMessage(e))
    } finally {
      setBusy(null)
    }
  }

  return (
    <div className="stack">
      <div className="row between">
        <div>
          <h1 className="page-title" style={{ marginBottom: 4 }}>
            Scan report
          </h1>
          {scan.data && (
            <p className="muted" style={{ margin: 0 }} data-testid="report-target">
              <span className="mono">{scan.data.target}</span> · {scan.data.platform} · {fmtDate(scan.data.created_at)} · <StatusBadge status={scan.data.status} testId="report-status" />
            </p>
          )}
        </div>
        <div className="row">
          <button type="button" className="btn" onClick={() => download('json')} disabled={busy !== null} data-testid="download-json">
            {busy === 'json' ? 'Preparing…' : 'Download JSON'}
          </button>
          <button type="button" className="btn" onClick={() => download('pdf')} disabled={busy !== null} data-testid="download-pdf">
            {busy === 'pdf' ? 'Preparing…' : 'Download PDF'}
          </button>
        </div>
      </div>
      {dlError && (
        <div className="alert bad" role="alert" data-testid="download-error">
          {dlError}
        </div>
      )}
      <ReportTabs scanId={id} />
      {scan.loading && !scan.data ? (
        <SkeletonBlock lines={4} />
      ) : scan.error && !scan.data ? (
        <Card>
          <ErrorState message={scan.error} onRetry={scan.reload} />
          <p className="small" style={{ textAlign: 'center' }}>
            <Link to="/app/history">Back to history</Link>
          </p>
        </Card>
      ) : (
        <Outlet context={{ scan: scan.data }} />
      )}
    </div>
  )
}
