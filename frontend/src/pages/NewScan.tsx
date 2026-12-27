import { androidEnabled } from '../lib/features'
import { useMemo, useState, type FormEvent } from 'react'
import { useNavigate } from 'react-router-dom'
import { AgentSelector } from '../components/AgentSelector'
import { Brand } from '../components/Logo'
import { Card } from '../components/Card'
import { ErrorState } from '../components/ErrorState'
import { SkeletonBlock } from '../components/Skeleton'
import { StatTiles } from '../components/StatTiles'
import { api, errorMessage } from '../lib/api'
import { normalizeSelection } from '../lib/agents'
import { isHttpUrl, totalsFromCounts } from '../lib/format'
import { useAsync } from '../lib/hooks'
import type { ApkUploadResult, ExpectedBehavior, Platform, ScanCreate, SecurityAuthorization } from '../types/api'

interface ExpectedRow {
  path: string
  statuses: string
}

const NEW_PROJECT = '__new__'

function buildExpected(rows: ExpectedRow[], consoleText: string): { value?: ExpectedBehavior; error?: string } {
  const expected_statuses: Record<string, number[]> = {}
  for (const r of rows) {
    if (!r.path.trim() && !r.statuses.trim()) continue
    if (!r.path.trim()) return { error: 'Each expected-status row needs a path (for example /admin*).' }
    const nums = r.statuses
      .split(',')
      .map((x) => x.trim())
      .filter(Boolean)
      .map(Number)
    if (!nums.length || nums.some((n) => !Number.isInteger(n) || n < 100 || n > 599)) return { error: `Status codes for "${r.path}" must be comma-separated HTTP codes such as 200, 404.` }
    expected_statuses[r.path.trim()] = nums
  }
  const allowed = consoleText
    .split('\n')
    .map((x) => x.trim())
    .filter(Boolean)
  if (!Object.keys(expected_statuses).length && !allowed.length) return {}
  return {
    value: {
      ...(Object.keys(expected_statuses).length ? { expected_statuses } : {}),
      ...(allowed.length ? { allowed_console_substrings: allowed } : {}),
    },
  }
}

export function NewScanPage() {
  const navigate = useNavigate()
  const caps = useAsync(() => api.getCapabilities(), [])
  const projects = useAsync(() => api.listProjects(), [])
  const scans = useAsync(() => api.listScans(), [])

  const [platform, setPlatform] = useState<Platform>('web')
  const [url, setUrl] = useState('')
  const [projectId, setProjectId] = useState<string>('')
  const [newName, setNewName] = useState('')
  const [attested, setAttested] = useState(false)
  const [objective, setObjective] = useState('')
  const [rows, setRows] = useState<ExpectedRow[]>([])
  const [consoleText, setConsoleText] = useState('')
  const [secKind, setSecKind] = useState<'' | SecurityAuthorization['kind']>('')
  const [secRef, setSecRef] = useState('')
  const [secApprover, setSecApprover] = useState('')
  const [secHosts, setSecHosts] = useState('')
  const [secExpires, setSecExpires] = useState('')
  const [selected, setSelected] = useState<string[]>([])
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  // Android
  const [apkFile, setApkFile] = useState<File | null>(null)
  const [apk, setApk] = useState<ApkUploadResult | null>(null)
  const [apkError, setApkError] = useState<string | null>(null)
  const [uploading, setUploading] = useState(false)
  const workers = useAsync(() => api.getAndroidWorkers(), [platform], platform === 'android' ? 10000 : undefined)

  const agents = useMemo(() => caps.data?.agents ?? [], [caps.data])
  const platformProjects = (projects.data ?? []).filter((p) => p.platform === platform)
  const effectiveProject = projectId || (platformProjects.length ? platformProjects[0].id : NEW_PROJECT)
  const workerOnline = workers.data?.worker_online === true
  const maxAgents = caps.data?.limits?.scan_max_agents
  const tooMany = typeof maxAgents === 'number' && selected.length > maxAgents

  const switchPlatform = (p: Platform) => {
    setPlatform(p)
    setSelected([])
    setProjectId('')
    setError(null)
  }

  const upload = async () => {
    if (!apkFile) return
    setUploading(true)
    setApkError(null)
    setApk(null)
    try {
      setApk(await api.uploadApk(apkFile, attested))
    } catch (e) {
      setApkError(errorMessage(e))
    } finally {
      setUploading(false)
    }
  }

  const target = platform === 'web' ? url.trim() : (apk?.apk_sha256 ?? '')
  const targetOk = platform === 'web' ? isHttpUrl(target) : Boolean(apk)
  const projectOk = effectiveProject !== NEW_PROJECT || newName.trim().length > 0
  const canSubmit = attested && targetOk && projectOk && selected.length > 0 && !tooMany && !submitting && (platform === 'web' || workerOnline)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (!canSubmit) return
    setError(null)
    const exp = buildExpected(rows, consoleText)
    if (exp.error) return setError(exp.error)
    let sec: SecurityAuthorization | undefined
    if (secKind) {
      const hosts = secHosts
        .split(',')
        .map((h) => h.trim())
        .filter(Boolean)
      sec = {
        kind: secKind,
        ...(secRef.trim() ? { reference: secRef.trim() } : {}),
        ...(secApprover.trim() ? { approver: secApprover.trim() } : {}),
        ...(hosts.length ? { hosts } : {}),
        ...(secExpires ? { expires_at: new Date(secExpires).toISOString() } : {}),
      }
    }
    setSubmitting(true)
    try {
      let pid = effectiveProject
      if (pid === NEW_PROJECT) pid = (await api.createProject({ name: newName.trim(), platform })).id
      const body: ScanCreate = {
        project_id: pid,
        platform,
        target,
        agents: normalizeSelection(agents, selected, platform),
        attestation: true,
        ...(objective.trim() ? { objective: objective.trim() } : {}),
        ...(platform === 'web' && exp.value ? { expected_behavior: exp.value } : {}),
        ...(platform === 'web' && sec ? { security_authorization: sec } : {}),
        idempotency_key: crypto.randomUUID(),
      }
      const res = await api.createScan(body)
      navigate(`/app/scans/${res.scan.id}/live`, { state: { autoAdded: res.auto_added_agents ?? [] } })
    } catch (err) {
      setError(errorMessage(err))
      setSubmitting(false)
    }
  }

  const tileTotals = scans.data && scans.data.length ? totalsFromCounts(scans.data.map((s) => s.counts)) : null

  return (
    <div className="stack" style={{ maxWidth: 760, margin: '0 auto' }}>
      <Card testId="new-scan-card">
        <div className="stack">
          <Brand to="/app" />
          <h1 style={{ fontSize: '1.3rem', margin: 0 }}>New Scan</h1>
          <div className="segmented" role="tablist" aria-label="Target type">
            <button type="button" role="tab" aria-selected={platform === 'web'} onClick={() => switchPlatform('web')} data-testid="tab-website">
              Website
            </button>
            {androidEnabled() && (
              <button type="button" role="tab" aria-selected={platform === 'android'} onClick={() => switchPlatform('android')} data-testid="tab-android">
                Android App
              </button>
            )}
          </div>

          <form className="stack" onSubmit={submit} aria-label="New scan" noValidate>
            {platform === 'web' ? (
              <label className="field">
                Website address
                <input type="url" inputMode="url" placeholder="https://example.com" value={url} onChange={(e) => setUrl(e.target.value)} data-testid="scan-url" aria-invalid={url !== '' && !isHttpUrl(url)} />
                {url !== '' && !isHttpUrl(url) && <span className="hint" style={{ color: 'var(--bad-fg)' }}>Enter a full http:// or https:// address.</span>}
              </label>
            ) : (
              <fieldset data-testid="apk-section">
                <legend>Android APK</legend>
                <div className="stack">
                  <label className="field">
                    APK file
                    <input type="file" accept=".apk,application/vnd.android.package-archive" onChange={(e) => { setApkFile(e.target.files?.[0] ?? null); setApk(null); setApkError(null) }} data-testid="apk-file" />
                    {caps.data?.limits?.max_apk_mb !== undefined && <span className="hint">Maximum size: {caps.data.limits.max_apk_mb} MB.</span>}
                  </label>
                  <div>
                    <button type="button" className="btn" disabled={!apkFile || !attested || uploading} onClick={upload} data-testid="apk-upload">
                      {uploading ? 'Uploading and validating…' : 'Upload and validate APK'}
                    </button>
                    {!attested && <span className="muted small"> Confirm the authorization statement below first.</span>}
                  </div>
                  {apkError && (
                    <div className="alert bad" role="alert" data-testid="apk-error">
                      APK rejected: {apkError}
                    </div>
                  )}
                  {apk && (
                    <div className="alert ok" data-testid="apk-result">
                      <strong>APK accepted.</strong>
                      <div className="small">Package: <span className="mono">{apk.package ?? 'not reported'}</span></div>
                      <div className="small">Version: {apk.version ?? 'not reported'}</div>
                      <div className="small">SHA-256: <span className="mono">{apk.apk_sha256}</span></div>
                    </div>
                  )}
                </div>
              </fieldset>
            )}

            <label className="field">
              Project
              <select value={effectiveProject} onChange={(e) => setProjectId(e.target.value)} data-testid="scan-project" disabled={projects.loading && !projects.data}>
                {platformProjects.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
                <option value={NEW_PROJECT}>+ Create new project…</option>
              </select>
            </label>
            {projects.error && <ErrorState message={projects.error} onRetry={projects.reload} />}
            {effectiveProject === NEW_PROJECT && (
              <label className="field">
                New project name
                <input type="text" value={newName} onChange={(e) => setNewName(e.target.value)} data-testid="scan-new-project-name" />
              </label>
            )}

            <label className="check">
              <input type="checkbox" checked={attested} onChange={(e) => setAttested(e.target.checked)} data-testid="scan-attestation" />
              <span>
                <strong>I am authorized to test this target</strong>
                <span className="muted small" style={{ display: 'block' }}>You must own the target or have explicit permission to test it.</span>
              </span>
            </label>

            {platform === 'web' && (
              <>
                <details data-testid="expected-behavior">
                  <summary>Expected behavior (optional)</summary>
                  <div className="stack" style={{ marginTop: 8 }}>
                    <p className="muted small" style={{ margin: 0 }}>Tell the tester which HTTP statuses are expected for specific paths and which console messages are acceptable, to reduce false alarms.</p>
                    {rows.map((r, i) => (
                      <div className="grid cols-2" key={i}>
                        <label className="field">
                          Path pattern
                          <input type="text" placeholder="/admin*" value={r.path} onChange={(e) => setRows(rows.map((x, j) => (j === i ? { ...x, path: e.target.value } : x)))} data-testid={`expected-path-${i}`} />
                        </label>
                        <label className="field">
                          Expected status codes
                          <div className="row" style={{ flexWrap: 'nowrap' }}>
                            <input type="text" placeholder="200, 404" value={r.statuses} onChange={(e) => setRows(rows.map((x, j) => (j === i ? { ...x, statuses: e.target.value } : x)))} data-testid={`expected-statuses-${i}`} />
                            <button type="button" className="btn small" onClick={() => setRows(rows.filter((_, j) => j !== i))} aria-label={`Remove expected status row ${i + 1}`}>
                              Remove
                            </button>
                          </div>
                        </label>
                      </div>
                    ))}
                    <div>
                      <button type="button" className="btn small" onClick={() => setRows([...rows, { path: '', statuses: '' }])} data-testid="expected-add-row">
                        Add path
                      </button>
                    </div>
                    <label className="field">
                      Allowed console substrings (one per line)
                      <textarea value={consoleText} onChange={(e) => setConsoleText(e.target.value)} data-testid="expected-console" />
                    </label>
                  </div>
                </details>

                <details data-testid="security-authorization">
                  <summary>Security authorization (optional)</summary>
                  <div className="stack" style={{ marginTop: 8 }}>
                    <p className="muted small" style={{ margin: 0 }}>Declare verified ownership or documented authorization if you want the Security module to be allowed to test this target. Without it the server may restrict the module.</p>
                    <label className="field">
                      Authorization kind
                      <select value={secKind} onChange={(e) => setSecKind(e.target.value as typeof secKind)} data-testid="sec-kind">
                        <option value="">None</option>
                        <option value="verified_ownership">Verified ownership</option>
                        <option value="documented_authorization">Documented authorization</option>
                      </select>
                    </label>
                    {secKind && (
                      <>
                        <label className="field">
                          Reference (ticket, document id, DNS record…)
                          <input type="text" value={secRef} onChange={(e) => setSecRef(e.target.value)} data-testid="sec-reference" />
                        </label>
                        <label className="field">
                          Approver
                          <input type="text" value={secApprover} onChange={(e) => setSecApprover(e.target.value)} data-testid="sec-approver" />
                        </label>
                        <label className="field">
                          Authorized hosts (comma separated)
                          <input type="text" value={secHosts} onChange={(e) => setSecHosts(e.target.value)} data-testid="sec-hosts" />
                        </label>
                        <label className="field">
                          Expires (optional)
                          <input type="datetime-local" value={secExpires} onChange={(e) => setSecExpires(e.target.value)} data-testid="sec-expires" />
                        </label>
                      </>
                    )}
                  </div>
                </details>
              </>
            )}

            <label className="field">
              Objective (optional)
              <input type="text" value={objective} onChange={(e) => setObjective(e.target.value)} data-testid="scan-objective" />
            </label>

            {platform === 'android' && (
              <div data-testid="android-worker-banner">
                {workers.loading && !workers.data ? (
                  <SkeletonBlock lines={1} />
                ) : workers.error ? (
                  <div className="alert warn" role="alert">
                    Could not determine Android worker status: {workers.error}. Submitting is disabled until the status is known.
                  </div>
                ) : workerOnline ? (
                  <div className="alert ok">An Android worker is online.</div>
                ) : (
                  <div className="alert warn" role="alert" data-testid="android-offline">
                    <strong>No Android worker or device is online.</strong> Android scans cannot run right now and the scan will not be started. Start the Android worker and check the Device Manager.
                  </div>
                )}
              </div>
            )}

            {caps.loading && !caps.data ? (
              <SkeletonBlock lines={5} />
            ) : caps.error && !caps.data ? (
              <ErrorState message={caps.error} onRetry={caps.reload} />
            ) : (
              <AgentSelector agents={agents} selected={selected} onChange={setSelected} platform={platform} />
            )}
            {tooMany && (
              <div className="alert warn" role="alert">
                At most {maxAgents} modules can be selected per scan.
              </div>
            )}

            {error && (
              <div className="alert bad" role="alert" data-testid="scan-error">
                {error}
              </div>
            )}
            <button type="submit" className="btn primary big" disabled={!canSubmit} data-testid="start-scan">
              {submitting ? 'Starting…' : 'Start Autonomous Analysis'}
            </button>
            {!canSubmit && !submitting && (
              <p className="muted small" style={{ margin: 0 }} data-testid="start-hint">
                {!targetOk ? (platform === 'web' ? 'Enter a valid website address.' : 'Upload and validate an APK first.') : !projectOk ? 'Name the new project.' : !attested ? 'Confirm the authorization statement.' : selected.length === 0 ? 'Select at least one module.' : platform === 'android' && !workerOnline ? 'Android worker is offline.' : ''}
              </p>
            )}
          </form>
        </div>
      </Card>

      <section aria-label="Totals across your scans">
        <StatTiles totals={tileTotals} busy={scans.loading} />
      </section>
    </div>
  )
}
