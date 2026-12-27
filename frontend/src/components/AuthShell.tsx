import type { ReactNode } from 'react'

const POINTS = ['Evidence for every finding', 'Code suggestions you can apply', 'Read-only: nothing is attacked or submitted']

/** Auth screens: a brand panel (hidden on small screens) beside the form card. Sits inside PublicLayout so the navbar and footer stay available. */
export function AuthShell({ title, subtitle, children }: { title: string; subtitle?: string; children: ReactNode }) {
  return (
    <div className="auth-wrap">
      <aside className="auth-aside" aria-hidden="true">
        <div className="aurora"><span /><span /><span /></div>
        <div className="auth-aside-inner">
          <img src="/logo.png" alt="" width={64} height={64} className="logo-img" />
          <h2>Know what is broken. Know how to fix it.</h2>
          <ul>
            {POINTS.map((p) => (
              <li key={p}><span className="tick">✓</span>{p}</li>
            ))}
          </ul>
        </div>
      </aside>
      <div className="auth-card card stack">
        <div>
          <h1>{title}</h1>
          {subtitle && <p className="muted" style={{ margin: '4px 0 0' }}>{subtitle}</p>}
        </div>
        {children}
      </div>
    </div>
  )
}
