import { useState, type FormEvent } from 'react'
import { Link, Navigate, useNavigate } from 'react-router-dom'
import { AuthShell } from '../components/AuthShell'
import { PasswordField } from '../components/PasswordField'
import { useAuth } from '../lib/auth'
import { checkPassword, friendlyAuthError, isEmail } from '../lib/password'
import { supabaseConfigured } from '../lib/supabase'

type Errors = { email?: string; password?: string; confirm?: string; terms?: string }

export function RegisterPage() {
  const { user, loading, signUp } = useAuth()
  const navigate = useNavigate()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [agree, setAgree] = useState(false)
  const [errors, setErrors] = useState<Errors>({})
  const [error, setError] = useState<string | null>(null)
  const [confirmEmail, setConfirmEmail] = useState(false)
  const [busy, setBusy] = useState(false)

  if (!loading && user) return <Navigate to="/app" replace />

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setError(null)
    const next: Errors = {}
    if (!isEmail(email)) next.email = 'Enter a valid email address.'
    if (!checkPassword(password).valid) next.password = 'Use at least 8 characters, including a letter and a number.'
    if (password !== confirm) next.confirm = 'Passwords do not match.'
    if (!agree) next.terms = 'You must accept the Terms and Privacy Policy.'
    setErrors(next)
    if (Object.keys(next).length) return
    setBusy(true)
    try {
      const r = await signUp(email.trim(), password)
      if (r.needsConfirmation) setConfirmEmail(true)
      else navigate('/app', { replace: true })
    } catch (err) {
      setError(friendlyAuthError(err, 'signup'))
    } finally {
      setBusy(false)
    }
  }

  if (confirmEmail) {
    return (
      <AuthShell title="Check your email">
        <div className="stack" data-testid="register-confirm">
          <p style={{ margin: 0 }}>
            We sent a confirmation link to <strong>{email}</strong>. Open it to activate your account, then sign in.
          </p>
          <Link className="btn primary large block" to="/login">
            Go to sign in
          </Link>
        </div>
      </AuthShell>
    )
  }

  return (
    <AuthShell title="Create your account" subtitle="Start scanning in a minute. No payment details needed.">
      <form className="stack" onSubmit={submit} aria-label="Create account" noValidate>
        {!supabaseConfigured && (
          <div className="alert warn" role="alert">
            Authentication is not configured (missing Supabase environment variables).
          </div>
        )}
        {error && (
          <div className="alert bad" role="alert" data-testid="register-error">
            {error}
          </div>
        )}
        <label className="field">
          Email
          <input type="email" autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} aria-invalid={errors.email ? true : undefined} data-testid="register-email" />
          {errors.email && <span className="field-error" role="alert">{errors.email}</span>}
        </label>
        <PasswordField label="Password" value={password} onChange={setPassword} autoComplete="new-password" testId="register-password" error={errors.password} showStrength />
        <PasswordField label="Confirm password" value={confirm} onChange={setConfirm} autoComplete="new-password" testId="register-confirm-password" error={errors.confirm} />
        <div>
          <label className="check">
            <input type="checkbox" checked={agree} onChange={(e) => setAgree(e.target.checked)} data-testid="register-terms" />
            <span className="small">
              I agree to the <Link to="/terms" target="_blank">Terms &amp; Conditions</Link> and <Link to="/privacy" target="_blank">Privacy Policy</Link>.
            </span>
          </label>
          {errors.terms && <span className="field-error" role="alert">{errors.terms}</span>}
        </div>
        <button type="submit" className="btn primary large block" disabled={busy} data-testid="register-submit">
          {busy ? 'Creating…' : 'Create account'}
        </button>
        <p className="small muted" style={{ margin: 0 }}>
          Already registered? <Link to="/login">Sign in</Link>
        </p>
      </form>
    </AuthShell>
  )
}
