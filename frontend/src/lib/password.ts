export interface PasswordRule {
  id: string
  label: string
  ok: boolean
}

export interface PasswordCheck {
  rules: PasswordRule[]
  /** 0 to 4: number of satisfied rule groups (length 8 and 12, mixed case, digit, symbol) mapped to a meter step */
  score: 0 | 1 | 2 | 3 | 4
  label: 'Too weak' | 'Weak' | 'Fair' | 'Good' | 'Strong'
  /** true when the minimum policy (8+ chars, a letter and a digit) is met */
  valid: boolean
}

const LABELS = ['Too weak', 'Weak', 'Fair', 'Good', 'Strong'] as const

/** Client-side policy and strength hint. The real enforcement is Supabase Auth (it hashes with bcrypt and may apply stricter rules). */
export function checkPassword(pw: string): PasswordCheck {
  const rules: PasswordRule[] = [
    { id: 'len', label: 'At least 8 characters', ok: pw.length >= 8 },
    { id: 'letter', label: 'A letter', ok: /[A-Za-z]/.test(pw) },
    { id: 'digit', label: 'A number', ok: /\d/.test(pw) },
  ]
  const valid = rules.every((r) => r.ok)
  let points = 0
  if (pw.length >= 8) points++
  if (pw.length >= 12) points++
  if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) points++
  if (/\d/.test(pw)) points++
  if (/[^A-Za-z0-9]/.test(pw)) points++
  const score = (valid ? Math.min(4, Math.max(1, points - 1)) : Math.min(1, points)) as 0 | 1 | 2 | 3 | 4
  return { rules, score: pw ? score : 0, label: LABELS[pw ? score : 0], valid }
}

export const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/
export const isEmail = (v: string): boolean => EMAIL_RE.test(v.trim())

/** Maps Supabase/network errors to messages a person can act on, without leaking whether an account exists. */
export function friendlyAuthError(err: unknown, mode: 'signin' | 'signup' | 'reset' | 'update'): string {
  const raw = err instanceof Error ? err.message : String(err ?? '')
  const m = raw.toLowerCase()
  if (m.includes('failed to fetch') || m.includes('networkerror') || m.includes('network request failed')) return 'Cannot reach the server. Check your connection and try again.'
  if (m.includes('invalid login credentials')) return 'Incorrect email or password.'
  if (m.includes('email not confirmed')) return 'Please confirm your email first: open the link we sent you, then sign in.'
  if (m.includes('rate limit') || m.includes('too many') || m.includes('security purposes')) return 'Too many attempts. Please wait a minute and try again.'
  if (mode === 'signup' && m.includes('already registered')) return 'An account with this email may already exist. Try signing in or resetting your password.'
  if (m.includes('password') && (m.includes('weak') || m.includes('short') || m.includes('least'))) return raw
  if (m.includes('same password')) return 'The new password must be different from your current one.'
  if (m.includes('session') && mode === 'update') return 'Your session expired. Please sign in again.'
  return raw || (mode === 'signin' ? 'Sign in failed.' : 'Something went wrong. Please try again.')
}
