import { androidEnabled } from '../lib/features'
import { useState, type FormEvent } from 'react'
import { useNavigate } from 'react-router-dom'
import { Async } from '../components/Async'
import { Badge } from '../components/Badge'
import { Card } from '../components/Card'
import { EmptyState } from '../components/EmptyState'
import { api, errorMessage } from '../lib/api'
import { PasswordField } from '../components/PasswordField'
import { useAuth } from '../lib/auth'
import { checkPassword, friendlyAuthError } from '../lib/password'
import { fmtDate } from '../lib/format'
import { useAsync } from '../lib/hooks'

function Profile() {
  const me = useAsync(() => api.getMe(), [])
  const [edited, setEdited] = useState<string | null>(null)
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [busy, setBusy] = useState(false)
  const name = edited ?? me.data?.display_name ?? ''
  const save = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setMsg(null)
    try {
      await api.updateMe(name.trim())
      setMsg({ ok: true, text: 'Profile saved.' })
      me.reload()
    } catch (x) {
      setMsg({ ok: false, text: errorMessage(x) })
    } finally {
      setBusy(false)
    }
  }
  return (
    <Card title="Profile" testId="settings-profile">
      <Async state={me} lines={2}>
        {(m) => (
          <form className="stack" onSubmit={save}>
            <p className="muted small" style={{ margin: 0 }}>
              Signed in as {m.email}
            </p>
            <label className="field">
              Display name
              <input type="text" value={name} onChange={(e) => setEdited(e.target.value)} data-testid="settings-display-name" />
            </label>
            {msg && (
              <div className={`alert ${msg.ok ? 'ok' : 'bad'}`} role={msg.ok ? 'status' : 'alert'} data-testid="profile-msg">
                {msg.text}
              </div>
            )}
            <div>
              <button type="submit" className="btn primary" disabled={busy} data-testid="settings-save-profile">
                {busy ? 'Saving…' : 'Save profile'}
              </button>
            </div>
          </form>
        )}
      </Async>
    </Card>
  )
}

function ChangePassword() {
  const { updatePassword } = useAuth()
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [errors, setErrors] = useState<{ password?: string; confirm?: string }>({})
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [busy, setBusy] = useState(false)
  const save = async (e: FormEvent) => {
    e.preventDefault()
    setMsg(null)
    const next: typeof errors = {}
    if (!checkPassword(password).valid) next.password = 'Use at least 8 characters, including a letter and a number.'
    if (password !== confirm) next.confirm = 'Passwords do not match.'
    setErrors(next)
    if (next.password || next.confirm) return
    setBusy(true)
    try {
      await updatePassword(password)
      setPassword('')
      setConfirm('')
      setMsg({ ok: true, text: 'Password updated.' })
    } catch (x) {
      setMsg({ ok: false, text: friendlyAuthError(x, 'update') })
    } finally {
      setBusy(false)
    }
  }
  return (
    <Card title="Password" testId="settings-password">
      <form className="stack" onSubmit={save} noValidate>
        <PasswordField label="New password" value={password} onChange={setPassword} autoComplete="new-password" testId="settings-new-password" error={errors.password} showStrength />
        <PasswordField label="Confirm new password" value={confirm} onChange={setConfirm} autoComplete="new-password" testId="settings-confirm-password" error={errors.confirm} />
        {msg && (
          <div className={`alert ${msg.ok ? 'ok' : 'bad'}`} role={msg.ok ? 'status' : 'alert'} data-testid="password-msg">
            {msg.text}
          </div>
        )}
        <div>
          <button type="submit" className="btn primary" disabled={busy || !password} data-testid="settings-save-password">
            {busy ? 'Saving…' : 'Change password'}
          </button>
        </div>
      </form>
    </Card>
  )
}

function Retention() {
  const settings = useAsync(() => api.getSettings(), [])
  const [editedDays, setEditedDays] = useState<string | null>(null)
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [busy, setBusy] = useState(false)
  const stored = settings.data?.retention_days
  const days = editedDays ?? (stored !== null && stored !== undefined ? String(stored) : '')
  const n = Number(days)
  const valid = Number.isInteger(n) && n >= 7 && n <= 365
  const save = async (e: FormEvent) => {
    e.preventDefault()
    if (!valid) return
    setBusy(true)
    setMsg(null)
    try {
      await api.updateSettings(n)
      setMsg({ ok: true, text: 'Retention saved.' })
      settings.reload()
    } catch (x) {
      setMsg({ ok: false, text: errorMessage(x) })
    } finally {
      setBusy(false)
    }
  }
  return (
    <Card title="Data retention" testId="settings-retention">
      <Async state={settings} lines={2}>
        {() => (
          <form className="stack" onSubmit={save}>
            <label className="field">
              Retention (days, 7 to 365)
              <input type="number" min={7} max={365} value={days} onChange={(e) => setEditedDays(e.target.value)} data-testid="settings-retention-days" aria-invalid={days !== '' && !valid} />
            </label>
            {msg && (
              <div className={`alert ${msg.ok ? 'ok' : 'bad'}`} role={msg.ok ? 'status' : 'alert'} data-testid="retention-msg">
                {msg.text}
              </div>
            )}
            <div>
              <button type="submit" className="btn primary" disabled={busy || !valid} data-testid="settings-save-retention">
                {busy ? 'Saving…' : 'Save retention'}
              </button>
            </div>
          </form>
        )}
      </Async>
    </Card>
  )
}

export function SettingsPage() {
  const caps = useAsync(() => api.getCapabilities(), [])
  const audit = useAsync(() => api.getAudit(50), [])
  const { signOut } = useAuth()
  const navigate = useNavigate()
  return (
    <div className="stack">
      <h1 className="page-title">Settings</h1>
      <Profile />
      <ChangePassword />
      <Retention />
      <Card title="Integrations" testId="settings-integrations">
        <Async state={caps} lines={3}>
          {(c) => (
            <ul className="stack" style={{ listStyle: 'none', padding: 0, margin: 0 }}>
              <li className="row between">
                <span>LLM ({c.integrations?.llm?.provider ?? 'unknown'})</span>
                <Badge tone={c.integrations?.llm?.configured ? 'ok' : 'warn'}>{c.integrations?.llm?.configured ? 'configured' : 'not configured'}</Badge>
              </li>
              <li className="row between">
                <span>MobSF</span>
                <Badge tone={c.integrations?.mobsf?.configured ? 'ok' : 'warn'}>{c.integrations?.mobsf?.configured ? 'configured' : 'not configured'}</Badge>
              </li>
              <li className="row between">
                <span>Queue ({c.integrations?.queue?.backend ?? 'unknown'})</span>
                <Badge tone={c.integrations?.queue?.online ? 'ok' : 'bad'}>{c.integrations?.queue?.online ? 'online' : 'offline'}</Badge>
              </li>
              {androidEnabled() && (
                <li className="row between">
                  <span>Android worker</span>
                  <Badge tone={c.integrations?.android_worker?.online ? 'ok' : 'warn'}>{c.integrations?.android_worker?.online ? 'online' : 'offline'}</Badge>
                </li>
              )}
              <li className="muted small">Limits: max APK {c.limits?.max_apk_mb ?? '—'} MB, max {c.limits?.scan_max_agents ?? '—'} agents per scan.</li>
            </ul>
          )}
        </Async>
      </Card>
      <Card title="Audit log" testId="settings-audit">
        <Async state={audit} lines={4}>
          {(list) =>
            list.length === 0 ? (
              <EmptyState title="No audit entries">Security-relevant actions will be listed here.</EmptyState>
            ) : (
              <div className="table-wrap">
                <table className="data">
                  <thead>
                    <tr>
                      <th>When</th>
                      <th>Action</th>
                      <th>Entity</th>
                    </tr>
                  </thead>
                  <tbody>
                    {list.map((a) => (
                      <tr key={a.id} data-testid={`audit-${a.id}`}>
                        <td>{fmtDate(a.created_at)}</td>
                        <td>{a.action}</td>
                        <td className="mono">{[a.entity_type, a.entity_id].filter(Boolean).join(' ') || '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )
          }
        </Async>
      </Card>
      <Card title="Session">
        <button
          type="button"
          className="btn"
          data-testid="settings-sign-out"
          onClick={async () => {
            await signOut()
            navigate('/', { replace: true })
          }}
        >
          Sign out
        </button>
      </Card>
    </div>
  )
}
