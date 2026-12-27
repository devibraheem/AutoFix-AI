import { useId, useState } from 'react'
import { checkPassword } from '../lib/password'

export function PasswordField({
  label,
  value,
  onChange,
  autoComplete,
  testId,
  error,
  showStrength = false,
  hint,
}: {
  label: string
  value: string
  onChange: (v: string) => void
  autoComplete: 'current-password' | 'new-password'
  testId: string
  error?: string | null
  showStrength?: boolean
  hint?: string
}) {
  const [visible, setVisible] = useState(false)
  const id = useId()
  const check = checkPassword(value)
  return (
    <div className="field" style={{ display: 'flex', flexDirection: 'column', gap: 4, fontWeight: 600, fontSize: '0.9rem', color: 'var(--navy-900)' }}>
      <label htmlFor={id}>{label}</label>
      <span className="pw-wrap">
        <input
          id={id}
          type={visible ? 'text' : 'password'}
          autoComplete={autoComplete}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          data-testid={testId}
          aria-invalid={error ? true : undefined}
          aria-describedby={`${id}-d`}
        />
        <button type="button" className="pw-toggle" onClick={() => setVisible((v) => !v)} aria-pressed={visible} data-testid={`${testId}-toggle`}>
          {visible ? 'Hide' : 'Show'}
        </button>
      </span>
      <span id={`${id}-d`} style={{ display: 'contents' }}>
        {error && (
          <span className="field-error" role="alert">
            {error}
          </span>
        )}
        {hint && !error && <span style={{ fontWeight: 400, color: 'var(--text-muted)', fontSize: '0.82rem' }}>{hint}</span>}
        {showStrength && value && (
          <>
            <span className="pw-meter" aria-hidden="true">
              {[1, 2, 3, 4].map((i) => (
                <span key={i} className={check.score >= i ? `on s${check.score}` : ''} />
              ))}
            </span>
            <span style={{ fontWeight: 600, fontSize: '0.82rem' }} data-testid={`${testId}-strength`}>
              Strength: {check.label}
            </span>
            <ul className="pw-rules">
              {check.rules.map((r) => (
                <li key={r.id} className={r.ok ? 'ok' : ''}>
                  {r.ok ? '✓' : '○'} {r.label}
                </li>
              ))}
            </ul>
          </>
        )}
      </span>
    </div>
  )
}
