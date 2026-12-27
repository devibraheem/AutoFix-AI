import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { AuthShell } from '../components/AuthShell'
import { useAuth } from '../lib/auth'
import { friendlyAuthError, isEmail } from '../lib/password'

export function ForgotPasswordPage() {
  const { requestPasswordReset } = useAuth()
  const [email, setEmail] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [sent, setSent] = useState(false)
  const [busy, setBusy] = useState(false)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setError(null)
    if (!isEmail(email)) return setError('Enter a valid email address.')
    setBusy(true)
    try {
      await requestPasswordReset(email.trim())
      setSent(true)
    } catch (err) {
      setError(friendlyAuthError(err, 'reset'))
    } finally {
      setBusy(false)
    }
  }

  if (sent) {
    return (
      <AuthShell title="Check your email">
        <div className="stack" data-testid="forgot-sent">
          <p style={{ margin: 0 }}>If an account exists for <strong>{email}</strong>, a password reset link is on its way. The link opens a page where you can choose a new password.</p>
          <Link className="btn primary large block" to="/login">
            Back to sign in
          </Link>
        </div>
      </AuthShell>
    )
  }
  return (
    <AuthShell title="Reset your password" subtitle="Enter your account email and we will send you a reset link.">
      <form className="stack" onSubmit={submit} noValidate aria-label="Reset password">
        {error && (
          <div className="alert bad" role="alert" data-testid="forgot-error">
            {error}
          </div>
        )}
        <label className="field">
          Email
          <input type="email" autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} data-testid="forgot-email" />
        </label>
        <button type="submit" className="btn primary large block" disabled={busy} data-testid="forgot-submit">
          {busy ? 'Sending…' : 'Send reset link'}
        </button>
        <p className="small muted" style={{ margin: 0 }}>
          <Link to="/login">Back to sign in</Link>
        </p>
      </form>
    </AuthShell>
  )
}
