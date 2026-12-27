import { Link } from 'react-router-dom'
import { fmtDate, isActiveScan } from '../lib/format'
import type { Project, Scan } from '../types/api'
import { StatusBadge } from './Badge'

export function ScanTable({ scans, projects, onDelete }: { scans: Scan[]; projects?: Project[]; onDelete?: (s: Scan) => void }) {
  const names = new Map((projects ?? []).map((p) => [p.id, p.name]))
  return (
    <div className="table-wrap">
      <table className="data" data-testid="scan-table">
        <thead>
          <tr>
            <th>Target</th>
            {projects && <th>Project</th>}
            <th>Platform</th>
            <th>Status</th>
            <th>Created</th>
            <th>
              <span className="sr-only">Actions</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {scans.map((s) => (
            <tr key={s.id} data-testid={`scan-row-${s.id}`}>
              <td className="mono" style={{ maxWidth: 280 }}>
                {s.target}
              </td>
              {projects && <td>{names.get(s.project_id) ?? '—'}</td>}
              <td>{s.platform}</td>
              <td>
                <StatusBadge status={s.status} />
              </td>
              <td>{fmtDate(s.created_at)}</td>
              <td>
                <div className="row">
                  <Link className="btn small" to={`/app/scans/${s.id}/live`} data-testid={`scan-live-${s.id}`}>
                    {isActiveScan(s) ? 'Live' : 'Progress'}
                  </Link>
                  <Link className="btn small" to={`/app/scans/${s.id}/functional`} data-testid={`scan-report-${s.id}`}>
                    Reports
                  </Link>
                  {onDelete && (
                    <button type="button" className="btn small danger" onClick={() => onDelete(s)} data-testid={`scan-delete-${s.id}`} aria-label={`Delete scan of ${s.target}`}>
                      Delete
                    </button>
                  )}
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
