import { useState, type FormEvent } from 'react'
import { Link, Navigate, useLocation, useNavigate } from 'react-router-dom'
import { AuthShell } from '../components/AuthShell'
import { PasswordField } from '../components/PasswordField'
import { useAuth } from '../lib/auth'
import { friendlyAuthError, isEmail } from '../lib/password'
import { supabaseConfigured } from '../lib/supabase'

export function LoginPage() {
  const { user, loading, signIn } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const from = (location.state as { from?: string } | null)?.from ?? '/app'
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [errors, setErrors] = useState<{ email?: string; password?: string }>({})
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  if (!loading && user) return <Navigate to={from} replace />

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setError(null)
    const next: typeof errors = {}
    if (!isEmail(email)) next.email = 'Enter a valid email address.'
    if (!password) next.password = 'Enter your password.'
    setErrors(next)
    if (next.email || next.password) return
    setBusy(true)
    try {
      await signIn(email.trim(), password)
      navigate(from, { replace: true })
    } catch (err) {
      setError(friendlyAuthError(err, 'signin'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <AuthShell title="Sign in" subtitle="Welcome back. Sign in to open your dashboard.">
      <form className="stack" onSubmit={submit} aria-label="Sign in" noValidate>
        {!supabaseConfigured && (
          <div className="alert warn" role="alert">
            Authentication is not configured (missing Supabase environment variables).
          </div>
        )}
        {error && (
          <div className="alert bad" role="alert" data-testid="login-error">
            {error}
          </div>
        )}
        <label className="field">
          Email
          <input type="email" autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} aria-invalid={errors.email ? true : undefined} data-testid="login-email" />
          {errors.email && <span className="field-error" role="alert">{errors.email}</span>}
        </label>
        <PasswordField label="Password" value={password} onChange={setPassword} autoComplete="current-password" testId="login-password" error={errors.password} />
        <div className="row between">
          <span />
          <Link to="/forgot-password" className="small" data-testid="forgot-link">Forgot password?</Link>
        </div>
        <button type="submit" className="btn primary large block" disabled={busy} data-testid="login-submit">
          {busy ? 'Signing in…' : 'Sign in'}
        </button>
        <p className="small muted" style={{ margin: 0 }}>
          No account? <Link to="/register">Create one</Link> · <Link to="/">Back to home</Link>
        </p>
      </form>
    </AuthShell>
  )
}
