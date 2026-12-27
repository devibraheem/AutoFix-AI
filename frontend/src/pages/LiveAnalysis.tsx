import { useCallback, useEffect, useRef, useState } from 'react'
import { Link, useLocation, useParams } from 'react-router-dom'
import { AgentCard } from '../components/AgentCard'
import { StatusBadge } from '../components/Badge'
import { Card } from '../components/Card'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { EmptyState } from '../components/EmptyState'
import { ErrorState } from '../components/ErrorState'
import { ReportTabs } from '../components/ReportLayout'
import { SkeletonBlock } from '../components/Skeleton'
import { agentLabel } from '../lib/agents'
import { ApiError, api, errorMessage } from '../lib/api'
import { fmtDate, isActiveScan } from '../lib/format'
import { FINISHED, POLL_MS, agentRows } from '../lib/live'
import type { Scan, ScanEvent } from '../types/api'

export function LivePage() {
  const { id = '' } = useParams()
  return <LiveInner key={id} id={id} />
}

function LiveInner({ id }: { id: string }) {
  const location = useLocation()
  const autoAdded = (location.state as { autoAdded?: string[] } | null)?.autoAdded ?? []

  const [scan, setScan] = useState<Scan | null>(null)
  const [events, setEvents] = useState<ScanEvent[]>([])
  const [error, setError] = useState<string | null>(null)
  const [eventsError, setEventsError] = useState<string | null>(null)
  const [fatal, setFatal] = useState(false)
  const [runKey, setRunKey] = useState(0)
  const afterRef = useRef(0)
  const logRef = useRef<HTMLOListElement>(null)
  const [confirmCancel, setConfirmCancel] = useState(false)
  const [cancelBusy, setCancelBusy] = useState(false)
  const [cancelError, setCancelError] = useState<string | null>(null)

  useEffect(() => {
    let cancelled = false
    let timer: ReturnType<typeof setTimeout> | undefined
    const tick = async () => {
      try {
        const s = await api.getScan(id)
        if (cancelled) return
        setScan(s)
        setError(null)
        setFatal(false)
        try {
          const ev = await api.getEvents(id, afterRef.current)
          if (cancelled) return
          if (ev.length) {
            afterRef.current = Math.max(afterRef.current, ...ev.map((e) => e.seq))
            setEvents((prev) => {
              const seen = new Set(prev.map((p) => p.seq))
              return [...prev, ...ev.filter((e) => !seen.has(e.seq))]
            })
          }
          setEventsError(null)
        } catch (e) {
          if (!cancelled) setEventsError(errorMessage(e))
        }
        if (isActiveScan(s)) timer = setTimeout(tick, POLL_MS)
      } catch (e) {
        if (cancelled) return
        setError(errorMessage(e))
        const status = e instanceof ApiError ? e.status : 0
        if (status === 401 || status === 403 || status === 404) setFatal(true)
        else timer = setTimeout(tick, POLL_MS * 2)
      }
    }
    afterRef.current = 0
    tick()
    return () => {
      cancelled = true
      if (timer) clearTimeout(timer)
    }
  }, [id, runKey])

  useEffect(() => {
    const el = logRef.current
    if (el) el.scrollTop = el.scrollHeight
  }, [events.length])

  const retry = useCallback(() => {
    setError(null)
    setRunKey((k) => k + 1)
  }, [])

  const doCancel = async () => {
    setCancelBusy(true)
    setCancelError(null)
    try {
      await api.cancelScan(id)
      setConfirmCancel(false)
      retry()
    } catch (e) {
      setCancelError(errorMessage(e))
    } finally {
      setCancelBusy(false)
    }
  }

  const rows = scan ? agentRows(scan) : []
  const finished = rows.filter((r) => r.progress && FINISHED.has(r.progress.state)).length
  const active = isActiveScan(scan)

  return (
    <div className="stack" data-testid="live-page">
      <div className="row between">
        <div>
          <h1 className="page-title" style={{ marginBottom: 4 }}>
            Live Analysis
          </h1>
          {scan && (
            <p className="muted" style={{ margin: 0 }}>
              <span className="mono">{scan.target}</span> · started {fmtDate(scan.started_at ?? scan.created_at)}
            </p>
          )}
        </div>
        <div className="row">
          {scan && <StatusBadge status={scan.status} testId="scan-status" />}
          {active && (
            <button type="button" className="btn danger" onClick={() => setConfirmCancel(true)} data-testid="cancel-scan">
              Cancel scan
            </button>
          )}
        </div>
      </div>

      {autoAdded.length > 0 && (
        <div className="alert info" role="status" data-testid="auto-added-note">
          The server added required modules to your selection: {autoAdded.map((a) => agentLabel(a)).join(', ')}.
        </div>
      )}

      {!scan && !error && <SkeletonBlock lines={5} />}
      {!scan && error && <Card><ErrorState message={error} onRetry={retry} /></Card>}
      {scan && error && !fatal && (
        <div className="alert warn" role="alert" data-testid="live-poll-error">
          Connection problem, retrying: {error}
        </div>
      )}
      {scan && fatal && <ErrorState message={error ?? 'Error'} onRetry={retry} />}

      {scan && (
        <>
          {scan.error && (
            <div className="alert bad" role="alert" data-testid="scan-error">
              Scan error: {scan.error}
            </div>
          )}
          <Card title="Agents">
            {rows.length > 0 && (
              <div style={{ marginBottom: 16 }}>
                <div className="row between small">
                  <span data-testid="progress-label">
                    {finished} of {rows.length} agent{rows.length === 1 ? '' : 's'} finished
                  </span>
                  {scan.progress?.current_step && <span className="muted" data-testid="current-step">{scan.progress.current_step}</span>}
                </div>
                <div className="progress-bar" role="progressbar" aria-valuemin={0} aria-valuemax={rows.length} aria-valuenow={finished} aria-label="Agents finished">
                  <span style={{ width: `${(finished / rows.length) * 100}%` }} />
                </div>
              </div>
            )}
            {rows.length === 0 ? (
              <EmptyState title="No agents reported yet">The scan has not reported any agent yet.</EmptyState>
            ) : (
              <div className="grid cols-2" data-testid="agent-cards">
                {rows.map((r) => (
                  <AgentCard key={r.id} agentId={r.id} progress={r.progress} />
                ))}
              </div>
            )}
          </Card>

          <Card title="Event log">
            {eventsError && (
              <div className="alert warn" role="alert" data-testid="events-error">
                Could not load events: {eventsError}
              </div>
            )}
            {events.length === 0 ? (
              <p className="muted" data-testid="events-empty">
                {active ? 'Waiting for events…' : 'No events were recorded for this scan.'}
              </p>
            ) : (
              <ol className="event-log" ref={logRef} tabIndex={0} aria-label="Scan events" data-testid="event-log">
                {events.map((e) => (
                  <li key={e.seq} data-testid={`event-${e.seq}`}>
                    <span className="muted">{new Date(e.ts).toLocaleTimeString()}</span> {e.agent_id ? `[${agentLabel(e.agent_id)}] ` : ''}
                    {e.message}
                  </li>
                ))}
              </ol>
            )}
          </Card>

          {!active && (
            <Card title="Reports" testId="reports-ready">
              <p>This scan has {scan.status}. Open the results:</p>
              <ReportTabs scanId={scan.id} />
              <Link className="btn primary" to={`/app/scans/${scan.id}/functional`} data-testid="open-reports">
                Open reports
              </Link>
            </Card>
          )}
        </>
      )}

      {confirmCancel && (
        <ConfirmDialog title="Cancel this scan?" danger confirmLabel="Cancel scan" busy={cancelBusy} onConfirm={doCancel} onCancel={() => setConfirmCancel(false)}>
          <p>Agents that have not finished will be asked to stop.</p>
          {cancelError && (
            <div className="alert bad" role="alert">
              {cancelError}
            </div>
          )}
        </ConfirmDialog>
      )}
    </div>
  )
}
