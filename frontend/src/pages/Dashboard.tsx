import { androidEnabled } from '../lib/features'
import { Link } from 'react-router-dom'
import { Async } from '../components/Async'
import { Badge } from '../components/Badge'
import { Card } from '../components/Card'
import { EmptyState } from '../components/EmptyState'
import { ScanTable } from '../components/ScanTable'
import { StatTiles } from '../components/StatTiles'
import { api } from '../lib/api'
import { totalsFromCounts } from '../lib/format'
import { useAuth } from '../lib/auth'
import { useAsync } from '../lib/hooks'
import type { Scan } from '../types/api'

const byNewest = (a: Scan, b: Scan) => (a.created_at < b.created_at ? 1 : -1)

export function DashboardPage() {
  const scans = useAsync(() => api.listScans(), [])
  const projects = useAsync(() => api.listProjects(), [])
  const caps = useAsync(() => api.getCapabilities(), [])
  const me = useAsync(() => api.getMe(), [])
  const { user } = useAuth()
  const who = me.data?.display_name || user?.email?.split('@')[0] || 'there'

  return (
    <div className="stack">
      <section className="welcome" data-testid="dashboard-welcome" aria-label="Welcome">
        <div>
          <h1>Welcome back, {who}</h1>
          <p>
            {user?.email}
            {me.data?.created_at ? ` · member since ${new Date(me.data.created_at).toLocaleDateString(undefined, { year: 'numeric', month: 'long', day: 'numeric' })}` : ''}
          </p>
        </div>
        <Link className="btn primary large" to="/app/safe-scan" data-testid="welcome-scan">
          Start a Simple Scan
        </Link>
      </section>

      <nav className="quick-grid" aria-label="Quick actions" data-testid="dashboard-quick">
        <Link className="quick" to="/app/safe-scan">
          <strong>Simple Scan</strong>
          <span>Scan any public URL, no setup.</span>
        </Link>
        <Link className="quick" to="/app/deep-scan">
          <strong>Deep Scan</strong>
          <span>Agents on a site you are authorised to test.</span>
        </Link>
        <Link className="quick" to="/app/projects">
          <strong>Projects</strong>
          <span>Manage targets and authorisations.</span>
        </Link>
        <Link className="quick" to="/app/history">
          <strong>History &amp; reports</strong>
          <span>Reopen findings and repairs.</span>
        </Link>
        <Link className="quick" to="/app/settings">
          <strong>Account settings</strong>
          <span>Profile, password and data retention.</span>
        </Link>
      </nav>

      <div>
        <h2 style={{ marginBottom: 4 }}>Quality overview</h2>
        <p className="page-sub" style={{ marginBottom: 0 }}>Counts are summed from your 20 most recent scans; a dash means no scan has reported that value yet.</p>
      </div>

      <Card title="Findings by category" testId="dashboard-overview">
        <Async state={scans} lines={4}>
          {(list) => {
            const latest = [...list].sort(byNewest).slice(0, 20)
            return (
              <div className="stack">
                <StatTiles totals={latest.length ? totalsFromCounts(latest.map((s) => s.counts)) : null} />
                <p className="muted small" style={{ margin: 0 }}>
                  Based on {latest.length} scan{latest.length === 1 ? '' : 's'}.
                </p>
              </div>
            )
          }}
        </Async>
      </Card>

      <div className="grid cols-2" style={{ alignItems: 'start' }}>
        <Card
          title="Recent scans"
          testId="dashboard-recent"
          actions={
            <Link className="btn small" to="/app/history">
              All scans
            </Link>
          }
        >
          <Async state={scans}>
            {(list) =>
              list.length === 0 ? (
                <EmptyState
                  title="No scans yet"
                  action={
                    <Link className="btn primary" to="/app/new-scan">
                      Start your first scan
                    </Link>
                  }
                >
                  Your scans will appear here once you start one.
                </EmptyState>
              ) : (
                <ScanTable scans={[...list].sort(byNewest).slice(0, 5)} projects={projects.data ?? undefined} />
              )
            }
          </Async>
        </Card>

        <Card title="Worker status" testId="dashboard-workers">
          <Async state={caps}>
            {(c) => (
              <ul className="stack" style={{ listStyle: 'none', padding: 0, margin: 0 }}>
                <li className="row between">
                  <span>Scan queue ({c.integrations?.queue?.backend ?? 'unknown'})</span>
                  <Badge tone={c.integrations?.queue?.online ? 'ok' : 'bad'} testId="worker-queue">
                    {c.integrations?.queue?.online ? 'online' : 'offline'}
                  </Badge>
                </li>
                {androidEnabled() && (
                  <>
                    <li className="row between">
                      <span>Android worker</span>
                      <Badge tone={c.integrations?.android_worker?.online ? 'ok' : 'warn'} testId="worker-android">
                        {c.integrations?.android_worker?.online ? 'online' : 'offline'}
                      </Badge>
                    </li>
                    <li>
                      <Link to="/app/devices">Open device manager</Link>
                    </li>
                  </>
                )}
              </ul>
            )}
          </Async>
        </Card>
      </div>
    </div>
  )
}
