import { androidEnabled } from '../lib/features'
import { useState } from 'react'
import { Async } from '../components/Async'
import { Card } from '../components/Card'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { EmptyState } from '../components/EmptyState'
import { ScanTable } from '../components/ScanTable'
import { api, errorMessage } from '../lib/api'
import { useAsync } from '../lib/hooks'
import type { Scan } from '../types/api'

export function HistoryPage() {
  const [projectId, setProjectId] = useState('')
  const [platform, setPlatform] = useState('')
  const [status, setStatus] = useState('')
  const projects = useAsync(() => api.listProjects(), [])
  const scans = useAsync(() => api.listScans(projectId || undefined), [projectId])
  const [toDelete, setToDelete] = useState<Scan | null>(null)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)

  const del = async () => {
    if (!toDelete) return
    setBusy(true)
    setErr(null)
    try {
      await api.deleteScan(toDelete.id)
      setToDelete(null)
      scans.reload()
    } catch (e) {
      setErr(errorMessage(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="stack">
      <h1 className="page-title">Scan history</h1>
      <Card>
        <div className="grid cols-3" style={{ marginBottom: 16 }}>
          <label className="field">
            Project
            <select value={projectId} onChange={(e) => setProjectId(e.target.value)} data-testid="filter-project">
              <option value="">All projects</option>
              {(projects.data ?? []).map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            Platform
            <select value={platform} onChange={(e) => setPlatform(e.target.value)} data-testid="filter-platform">
              <option value="">All platforms</option>
              <option value="web">Website</option>
              {androidEnabled() && <option value="android">Android</option>}
            </select>
          </label>
          <label className="field">
            Status
            <select value={status} onChange={(e) => setStatus(e.target.value)} data-testid="filter-status">
              <option value="">All statuses</option>
              {['queued', 'running', 'completed', 'failed', 'cancelled'].map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
          </label>
        </div>
        <Async state={scans}>
          {(list) => {
            const shown = list.filter((s) => (!platform || s.platform === platform) && (!status || s.status === status)).sort((a, b) => (a.created_at < b.created_at ? 1 : -1))
            if (list.length === 0) return <EmptyState title="No scans yet">Start a scan from the New Scan page.</EmptyState>
            if (shown.length === 0) return <EmptyState title="No scans match these filters">Change or clear the filters to see more.</EmptyState>
            return <ScanTable scans={shown} projects={projects.data ?? []} onDelete={setToDelete} />
          }}
        </Async>
      </Card>
      {toDelete && (
        <ConfirmDialog title="Delete this scan?" danger confirmLabel="Delete scan" busy={busy} onConfirm={del} onCancel={() => { setToDelete(null); setErr(null) }}>
          <p>
            The scan of <span className="mono">{toDelete.target}</span> will be deleted together with its findings and evidence files. This cannot be undone.
          </p>
          {err && (
            <div className="alert bad" role="alert">
              {err}
            </div>
          )}
        </ConfirmDialog>
      )}
    </div>
  )
}
