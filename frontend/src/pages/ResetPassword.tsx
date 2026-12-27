import { useState, type FormEvent } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { AuthShell } from '../components/AuthShell'
import { PasswordField } from '../components/PasswordField'
import { SkeletonBlock } from '../components/Skeleton'
import { useAuth } from '../lib/auth'
import { checkPassword, friendlyAuthError } from '../lib/password'

/** Target of the reset e-mail. Supabase turns the link into a recovery session, so a signed-in user here may set a new password. */
export function ResetPasswordPage() {
  const { user, loading, updatePassword } = useAuth()
  const navigate = useNavigate()
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [errors, setErrors] = useState<{ password?: string; confirm?: string }>({})
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  if (loading) {
    return (
      <AuthShell title="Choose a new password">
        <SkeletonBlock lines={3} />
      </AuthShell>
    )
  }
  if (!user) {
    return (
      <AuthShell title="Link expired or invalid">
        <div className="stack" data-testid="reset-invalid">
          <p style={{ margin: 0 }}>This reset link is no longer valid. Request a new one to continue.</p>
          <Link className="btn primary large block" to="/forgot-password">
            Request a new link
          </Link>
        </div>
      </AuthShell>
    )
  }

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setError(null)
    const next: typeof errors = {}
    if (!checkPassword(password).valid) next.password = 'Use at least 8 characters, including a letter and a number.'
    if (password !== confirm) next.confirm = 'Passwords do not match.'
    setErrors(next)
    if (next.password || next.confirm) return
    setBusy(true)
    try {
      await updatePassword(password)
      navigate('/app', { replace: true })
    } catch (err) {
      setError(friendlyAuthError(err, 'update'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <AuthShell title="Choose a new password" subtitle={`For ${user.email}`}>
      <form className="stack" onSubmit={submit} noValidate aria-label="New password">
        {error && (
          <div className="alert bad" role="alert" data-testid="reset-error">
            {error}
          </div>
        )}
        <PasswordField label="New password" value={password} onChange={setPassword} autoComplete="new-password" testId="reset-password" error={errors.password} showStrength />
        <PasswordField label="Confirm new password" value={confirm} onChange={setConfirm} autoComplete="new-password" testId="reset-confirm" error={errors.confirm} />
        <button type="submit" className="btn primary large block" disabled={busy} data-testid="reset-submit">
          {busy ? 'Saving…' : 'Save new password'}
        </button>
      </form>
    </AuthShell>
  )
}
