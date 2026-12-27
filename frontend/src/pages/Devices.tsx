import { Link } from 'react-router-dom'
import { Async } from '../components/Async'
import { Badge } from '../components/Badge'
import { Card } from '../components/Card'
import { EmptyState } from '../components/EmptyState'
import { api } from '../lib/api'
import { fmtDate, fmtNum } from '../lib/format'
import { useAsync } from '../lib/hooks'

export function DevicesPage() {
  const state = useAsync(() => api.getAndroidWorkers(), [], 5000)
  return (
    <div className="stack">
      <div className="row between">
        <h1 className="page-title">Device Manager</h1>
        <button type="button" className="btn" onClick={state.reload} data-testid="devices-refresh">
          Refresh
        </button>
      </div>
      <Card testId="device-manager">
        <Async state={state}>
          {(d) => (
            <div className="stack">
              <div className="row">
                <strong>Android worker:</strong>
                <Badge tone={d.worker_online ? 'ok' : 'bad'} testId="device-status">
                  {d.worker_online ? 'online' : 'offline'}
                </Badge>
                <span className="muted small" data-testid="queue-info">
                  Queue: {fmtNum(d.queue?.queued)} queued · {fmtNum(d.queue?.running)} running
                </span>
              </div>
              {!d.worker_online && (
                <div className="alert warn" data-testid="devices-offline">
                  No Android worker is online. Android scans cannot run until a worker connects; Auto Detect & Fix will not simulate a device.
                </div>
              )}
              {d.current_job ? (
                <div className="alert info" data-testid="current-job">
                  Current job: <Link to={`/app/scans/${d.current_job.scan_id}/live`}>scan {d.current_job.scan_id}</Link>
                  {d.current_job.phase ? ` (${d.current_job.phase})` : ''}
                </div>
              ) : (
                <p className="muted small" data-testid="no-current-job">No job is currently running.</p>
              )}
              {d.workers?.length ? (
                <div className="table-wrap">
                  <table className="data" data-testid="worker-table">
                    <thead>
                      <tr>
                        <th>Worker</th>
                        <th>Status</th>
                        <th>Android</th>
                        <th>Model</th>
                        <th>Kind</th>
                        <th>State</th>
                        <th>Last seen</th>
                      </tr>
                    </thead>
                    <tbody>
                      {d.workers.map((w) => (
                        <tr key={w.worker_id} data-testid={`worker-${w.worker_id}`}>
                          <td className="mono">{w.worker_id}</td>
                          <td>
                            <Badge tone={w.online ? 'ok' : 'bad'}>{w.online ? 'online' : 'offline'}</Badge>
                          </td>
                          <td>{w.android_version ?? '—'}</td>
                          <td>{w.device_model ?? '—'}</td>
                          <td>{w.device_kind ?? '—'}</td>
                          <td>{w.state ?? '—'}</td>
                          <td>{fmtDate(w.last_seen)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <EmptyState title="No workers registered">No Android worker has reported in.</EmptyState>
              )}
            </div>
          )}
        </Async>
      </Card>
    </div>
  )
}
